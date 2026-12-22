// SPDX-License-Identifier: Apache-2.0
//! End-to-end M2.2 verification (`mode=vfs`): Ring-3 `virtio-blk-drv` + Ring-3
//! `vfs-srv` (`RusticFS` on `/` and `TmpFs` on `/tmp`), disk-loaded ELF64 execution
//! via `SPAWN_ELF_VMO` (`/bin/disk-probe.elf`), 1 MiB persistence across two
//! independent QEMU boots, O(1) CoW snapshots/diff/rollback, end-to-end CRC32C
//! corruption rejection, and zero leaked kernel frames/handles/VMOs/HW caps.
//!
//! The kernel stays filesystem-agnostic: wire frame constants (`VFS_WIRE_VERSION = 1`)
//! and fixed payload decoders live locally inside this test fixture without pulling
//! `rustic-vfs` or `rustic-rusticfs` into `kernel/Cargo.toml`.

use super::super::native::catalog;
use super::{Exit, Manager, Memory, Pid, State};
use crate::arch::{Serial, pcie};
use alloc::{string::String, vec, vec::Vec};
use core::fmt::Write;
use rustic_abi::{ipc as ipc_abi, runtime as rt_abi, vmo as vmo_abi};
use rustic_kernel::acpi::McfgEntry;

const CLIENT_OWNER: u64 = u64::MAX - 1;
const PAGE_BYTES: usize = 4096;
const VFS_VMO_PAGES: u64 = 17; // Page 0: input paths/names, Pages 1..17: 64 KiB data/output window
const VFS_VMO_BYTES: u64 = VFS_VMO_PAGES * PAGE_BYTES as u64;
const PATH_A_OFF: usize = 0;
const PATH_B_OFF: usize = 1024;
const DATA_OFF: usize = 4096;
const DATA_CAP: usize = 65_536;
const BIG_FILE_BYTES: usize = 1_048_576; // 16 x 64 KiB = 1 MiB
const STEP_BUDGET: usize = 200_000;

// VFS IPC wire protocol v1 constants (mirrors `crates/vfs/src/wire.rs`).
const VFS_WIRE_VERSION: u16 = 1;
const VFS_OP_ATTACH_VMO: u16 = 1;
const VFS_OP_OPEN: u16 = 2;
const VFS_OP_READ: u16 = 3;
const VFS_OP_WRITE: u16 = 4;
const VFS_OP_SEEK: u16 = 5;
const VFS_OP_CLOSE: u16 = 6;
const VFS_OP_STAT: u16 = 7;
const VFS_OP_READDIR: u16 = 8;
const VFS_OP_MKDIR: u16 = 9;
const VFS_OP_UNLINK: u16 = 10;
const VFS_OP_RMDIR: u16 = 11;
const VFS_OP_RENAME: u16 = 12;
const VFS_OP_FSYNC: u16 = 13;
const VFS_OP_STATFS: u16 = 14;
const VFS_OP_SNAP_CREATE: u16 = 15;
const VFS_OP_SNAP_LIST: u16 = 16;
const VFS_OP_SNAP_ROLLBACK: u16 = 17;
const VFS_OP_SNAP_DELETE: u16 = 18;
const VFS_OP_SNAP_DIFF: u16 = 19;

const OPEN_READ: u32 = 1 << 0;
const OPEN_WRITE: u32 = 1 << 1;
const OPEN_CREATE: u32 = 1 << 2;
const OPEN_TRUNCATE: u32 = 1 << 3;

const SEEK_WHENCE_START: u32 = 0;
const SNAP_DIFF_FLAG_HAS_FROM: u32 = 1 << 0;
const SNAP_DIFF_FLAG_HAS_TO: u32 = 1 << 1;

const VFS_ERR_CHECKSUM: u32 = 3;
const VFS_ERR_NOT_FOUND: u32 = 4;

const STAT_ENCODED_LEN: usize = 64;
const FS_STATS_ENCODED_LEN: usize = 40;
const DIR_ENTRY_MIN_LEN: usize = 20;
const SNAP_INFO_MIN_LEN: usize = 36;
const DIFF_ENTRY_MIN_LEN: usize = 12;

const FILE_KIND_FILE: u8 = 1;
const FILE_KIND_DIR: u8 = 2;

const DIFF_ADDED: u8 = 1;
const DIFF_MODIFIED: u8 = 3;

// Disk-resident `disk-probe` IPC challenge/response protocol.
const PROBE_OP_CHALLENGE: u64 = 1;
const PROBE_STATUS_OK: u64 = 0;
const FNV1A_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

// Pre-seeded disk content & deterministic data contracts.
const WELCOME_SEED: &[u8] = b"RusticOS M2.2 RusticFS + Ring-3 VFS + disk ELF64 verification\n";
const VICTIM_MAGIC: &[u8; 32] = b"RUSTICFS_CORRUPT_VICTIM_M22_BLK\0";
const PHASE1_MARKER: &[u8] = b"phase1-ok\n";

fn victim_expected_block() -> Vec<u8> {
    let mut block = vec![0u8; PAGE_BYTES];
    block[..32].copy_from_slice(VICTIM_MAGIC);
    for (i, byte) in block[32..].iter_mut().enumerate() {
        let index = i + 32;
        *byte = ((index * 73 + 19) % 251 + 1) as u8;
    }
    block
}

const fn big_file_byte(index: usize) -> u8 {
    (((index * 131) ^ ((index >> 8) * 17) ^ ((index >> 16) * 37) ^ 0xA5) & 0xFF) as u8
}

fn fill_big_chunk(offset: usize, buf: &mut [u8]) {
    for (i, byte) in buf.iter_mut().enumerate() {
        *byte = big_file_byte(offset + i);
    }
}

const fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    let mut i = 0;
    while i < bytes.len() {
        hash ^= bytes[i] as u64;
        hash = hash.wrapping_mul(FNV1A_PRIME);
        i += 1;
    }
    hash
}

fn expected_probe_checksum(magic_seed: u64, challenge_seed: u64, pid: u64, heap_len: usize) -> u64 {
    let mut hash = FNV1A_OFFSET;
    hash = fnv1a_update(hash, &magic_seed.to_le_bytes());
    hash = fnv1a_update(hash, &challenge_seed.to_le_bytes());
    hash = fnv1a_update(hash, &pid.to_le_bytes());
    let xor = challenge_seed ^ magic_seed;
    for i in 0..heap_len {
        let byte = ((i as u64).wrapping_mul(37).wrapping_add(xor) & 0xFF) as u8;
        hash ^= byte as u64;
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    hash
}

fn write_vmo(memory: &Memory, frames: &[u64], offset: usize, data: &[u8]) {
    assert!(
        offset
            .checked_add(data.len())
            .is_some_and(|end| end <= frames.len() * PAGE_BYTES)
    );
    let hhdm = memory.hhdm();
    let mut done = 0;
    while done < data.len() {
        let pos = offset + done;
        let page = pos / PAGE_BYTES;
        let page_off = pos % PAGE_BYTES;
        let chunk = (PAGE_BYTES - page_off).min(data.len() - done);
        let dst = (hhdm + frames[page] + page_off as u64) as *mut u8;
        // SAFETY: `frames[page]` is an allocated RAM frame owned by a live kernel-client
        // VMO mapped RW/NX in HHDM. No Ring-3 process executes during this synchronous
        // helper, `data` is disjoint kernel memory, and `[page_off, page_off + chunk)`
        // stays strictly within this 4 KiB frame.
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr().add(done), dst, chunk);
        }
        done += chunk;
    }
}

fn read_vmo(memory: &Memory, frames: &[u64], offset: usize, out: &mut [u8]) {
    assert!(
        offset
            .checked_add(out.len())
            .is_some_and(|end| end <= frames.len() * PAGE_BYTES)
    );
    let hhdm = memory.hhdm();
    let mut done = 0;
    while done < out.len() {
        let pos = offset + done;
        let page = pos / PAGE_BYTES;
        let page_off = pos % PAGE_BYTES;
        let chunk = (PAGE_BYTES - page_off).min(out.len() - done);
        let src = (hhdm + frames[page] + page_off as u64) as *const u8;
        // SAFETY: `frames[page]` is an allocated RAM frame owned by a live kernel-client
        // VMO mapped RW/NX in HHDM. No Ring-3 process executes during this synchronous
        // helper, `out` is disjoint kernel memory, and `[page_off, page_off + chunk)`
        // stays strictly within this 4 KiB frame.
        unsafe {
            core::ptr::copy_nonoverlapping(src, out.as_mut_ptr().add(done), chunk);
        }
        done += chunk;
    }
}

fn encode_ipc_request(correlation: u64, words: [u64; 8]) -> [u8; ipc_abi::MAX_MESSAGE] {
    let mut wire = [0u8; ipc_abi::MAX_MESSAGE];
    wire[..2].copy_from_slice(&ipc_abi::VERSION.to_le_bytes());
    wire[2..4].copy_from_slice(&ipc_abi::DATA.to_le_bytes());
    wire[4..8].copy_from_slice(&(ipc_abi::PAYLOAD as u32).to_le_bytes());
    wire[8..16].copy_from_slice(&correlation.to_le_bytes());
    wire[ipc_abi::HEADER..].copy_from_slice(&rt_abi::encode(words));
    wire
}

const fn vfs_header(op: u16, flags: u32) -> u64 {
    (VFS_WIRE_VERSION as u64) | ((op as u64) << 16) | ((flags as u64) << 32)
}

const fn pack_slice32(offset: usize, len: usize) -> u64 {
    (offset as u32 as u64) | ((len as u32 as u64) << 32)
}

fn read_u16(bytes: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([bytes[off], bytes[off + 1]])
}

fn read_u32(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

fn read_u64(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        bytes[off],
        bytes[off + 1],
        bytes[off + 2],
        bytes[off + 3],
        bytes[off + 4],
        bytes[off + 5],
        bytes[off + 6],
        bytes[off + 7],
    ])
}

#[derive(Debug)]
struct StatInfo {
    ino: u64,
    kind: u8,
    size: u64,
}

fn decode_stat(bytes: &[u8]) -> StatInfo {
    assert_eq!(bytes.len(), STAT_ENCODED_LEN);
    assert_eq!(&bytes[9..12], &[0, 0, 0]);
    assert_eq!(&bytes[36..40], &[0, 0, 0, 0]);
    StatInfo {
        ino: read_u64(bytes, 0),
        kind: bytes[8],
        size: read_u64(bytes, 16),
    }
}

#[derive(Debug)]
struct FsStatsInfo {
    block_size: u32,
    snapshot_count: u32,
    total_blocks: u64,
    used_blocks: u64,
    free_blocks: u64,
}

fn decode_fs_stats(bytes: &[u8]) -> FsStatsInfo {
    assert_eq!(bytes.len(), FS_STATS_ENCODED_LEN);
    FsStatsInfo {
        block_size: read_u32(bytes, 0),
        snapshot_count: read_u32(bytes, 4),
        total_blocks: read_u64(bytes, 8),
        used_blocks: read_u64(bytes, 16),
        free_blocks: read_u64(bytes, 24),
    }
}

#[derive(Debug)]
struct DirEntryInfo {
    name: String,
    kind: u8,
    size: u64,
}

fn decode_dir_entries(bytes: &[u8]) -> Vec<DirEntryInfo> {
    assert!(bytes.len() >= 4);
    let count = read_u32(bytes, 0) as usize;
    let mut entries = Vec::with_capacity(count);
    let mut pos = 4usize;
    for _ in 0..count {
        assert!(bytes.len() - pos >= DIR_ENTRY_MIN_LEN);
        let size = read_u64(bytes, pos + 8);
        let kind = bytes[pos + 16];
        assert_eq!(bytes[pos + 17], 0);
        let name_len = usize::from(read_u16(bytes, pos + 18));
        pos += DIR_ENTRY_MIN_LEN;
        let name = core::str::from_utf8(&bytes[pos..pos + name_len]).expect("dir entry UTF-8");
        pos += name_len;
        entries.push(DirEntryInfo {
            name: String::from(name),
            kind,
            size,
        });
    }
    assert_eq!(pos, bytes.len());
    entries
}

#[derive(Debug)]
struct SnapshotEntryInfo {
    id: u64,
    name: String,
}

fn decode_snapshot_list(bytes: &[u8]) -> Vec<SnapshotEntryInfo> {
    assert!(bytes.len() >= 4);
    let count = read_u32(bytes, 0) as usize;
    let mut out = Vec::with_capacity(count);
    let mut pos = 4usize;
    for _ in 0..count {
        assert!(bytes.len() - pos >= SNAP_INFO_MIN_LEN);
        let id = read_u64(bytes, pos);
        let name_len = usize::from(read_u16(bytes, pos + 32));
        assert_eq!(&bytes[pos + 34..pos + 36], &[0, 0]);
        pos += SNAP_INFO_MIN_LEN;
        let name = core::str::from_utf8(&bytes[pos..pos + name_len]).expect("snapshot UTF-8");
        pos += name_len;
        out.push(SnapshotEntryInfo {
            id,
            name: String::from(name),
        });
    }
    assert_eq!(pos, bytes.len());
    out
}

#[derive(Debug)]
struct DiffEntryInfo {
    path: String,
    kind: u8,
    file_kind: u8,
}

fn decode_diff_entries(bytes: &[u8]) -> Vec<DiffEntryInfo> {
    assert!(bytes.len() >= 4);
    let count = read_u32(bytes, 0) as usize;
    let mut out = Vec::with_capacity(count);
    let mut pos = 4usize;
    for _ in 0..count {
        assert!(bytes.len() - pos >= DIFF_ENTRY_MIN_LEN);
        let kind = bytes[pos + 8];
        let file_kind = bytes[pos + 9];
        let path_len = usize::from(read_u16(bytes, pos + 10));
        pos += DIFF_ENTRY_MIN_LEN;
        let path = core::str::from_utf8(&bytes[pos..pos + path_len]).expect("diff path UTF-8");
        pos += path_len;
        out.push(DiffEntryInfo {
            path: String::from(path),
            kind,
            file_kind,
        });
    }
    assert_eq!(pos, bytes.len());
    out
}

struct VfsClient {
    vfs_pid: Pid,
    blk_pid: Pid,
    client_ep: u64,
    vmo_frames: Vec<u64>,
    next_id: u64,
}

impl VfsClient {
    fn call(
        &mut self,
        manager: &mut Manager,
        memory: &mut Memory,
        op: u16,
        flags: u32,
        args: [u64; 6],
    ) -> Result<(u64, u64), u32> {
        let req_id = self.next_id;
        self.next_id += 1;
        let words = [
            vfs_header(op, flags),
            req_id,
            args[0],
            args[1],
            args[2],
            args[3],
            args[4],
            args[5],
        ];
        let wire = encode_ipc_request(req_id, words);
        manager
            .broker
            .send(CLIENT_OWNER, self.client_ep, &wire)
            .expect("send VFS IPC request");
        let mut idle_waits = 0u32;
        for _ in 0..STEP_BUDGET {
            if let Ok(message) = manager.broker.peek(CLIENT_OWNER, self.client_ep) {
                assert_eq!(message.length(), ipc_abi::MAX_MESSAGE);
                let raw = message.encode();
                manager
                    .broker
                    .consume(CLIENT_OWNER, self.client_ep)
                    .expect("consume VFS reply");
                let corr = read_u64(&raw, 8);
                assert_eq!(corr, req_id, "mismatched VFS IPC correlation");
                let reply = rt_abi::decode(&raw[ipc_abi::HEADER..]).expect("decode VFS reply");
                assert_eq!(
                    (reply[0] & 0xFFFF) as u16,
                    VFS_WIRE_VERSION,
                    "bad VFS wire version"
                );
                assert_eq!((reply[0] >> 16) & 0xFFFF, 0, "nonzero VFS reply reserved");
                assert_eq!(reply[1], req_id, "mismatched VFS reply request_id");
                assert_eq!(&reply[4..8], &[0, 0, 0, 0], "nonzero VFS reply padding");
                let status = (reply[0] >> 32) as u32;
                return if status == 0 {
                    Ok((reply[2], reply[3]))
                } else {
                    Err(status)
                };
            }
            if matches!(manager.state(self.vfs_pid).unwrap(), State::Exited(_)) {
                panic!(
                    "vfs-srv exited unexpectedly during op={op}: {:?} (virtio-blk-drv={:?})",
                    manager.state(self.vfs_pid),
                    manager.state(self.blk_pid)
                );
            }
            if matches!(manager.state(self.blk_pid).unwrap(), State::Exited(_)) {
                panic!(
                    "virtio-blk-drv exited unexpectedly during op={op}: {:?} (vfs-srv={:?})",
                    manager.state(self.blk_pid),
                    manager.state(self.vfs_pid)
                );
            }
            if manager.step(memory).unwrap().is_none() {
                idle_waits += 1;
                assert!(idle_waits <= 500, "VFS stack stalled during op={op}");
                let guard = crate::arch::interrupts::Mask::acquire();
                guard.sleep();
            }
        }
        panic!("VFS RPC op={op} timed out");
    }

    fn write_path(&self, memory: &Memory, offset: usize, text: &str) -> (u64, u64) {
        assert!(text.len() <= 1024);
        write_vmo(memory, &self.vmo_frames, offset, text.as_bytes());
        (offset as u64, text.len() as u64)
    }

    fn attach_vmo(&mut self, manager: &mut Manager, memory: &mut Memory, peer_vmo: u64) {
        let (mapped, zero) = self
            .call(
                manager,
                memory,
                VFS_OP_ATTACH_VMO,
                0,
                [peer_vmo, VFS_VMO_BYTES, 0, 0, 0, 0],
            )
            .expect("AttachVmo failed");
        assert_eq!(mapped, VFS_VMO_BYTES);
        assert_eq!(zero, 0);
    }

    fn stat(
        &mut self,
        manager: &mut Manager,
        memory: &mut Memory,
        path: &str,
    ) -> Result<StatInfo, u32> {
        let (off, len) = self.write_path(memory, PATH_A_OFF, path);
        let (n, zero) = self.call(
            manager,
            memory,
            VFS_OP_STAT,
            0,
            [off, len, DATA_OFF as u64, STAT_ENCODED_LEN as u64, 0, 0],
        )?;
        assert_eq!(n, STAT_ENCODED_LEN as u64);
        assert_eq!(zero, 0);
        let mut raw = [0u8; STAT_ENCODED_LEN];
        read_vmo(memory, &self.vmo_frames, DATA_OFF, &mut raw);
        Ok(decode_stat(&raw))
    }

    fn statfs(&mut self, manager: &mut Manager, memory: &mut Memory, path: &str) -> FsStatsInfo {
        let (off, len) = self.write_path(memory, PATH_A_OFF, path);
        let (n, zero) = self
            .call(
                manager,
                memory,
                VFS_OP_STATFS,
                0,
                [off, len, DATA_OFF as u64, FS_STATS_ENCODED_LEN as u64, 0, 0],
            )
            .expect("StatFs failed");
        assert_eq!(n, FS_STATS_ENCODED_LEN as u64);
        assert_eq!(zero, 0);
        let mut raw = [0u8; FS_STATS_ENCODED_LEN];
        read_vmo(memory, &self.vmo_frames, DATA_OFF, &mut raw);
        decode_fs_stats(&raw)
    }

    fn readdir(
        &mut self,
        manager: &mut Manager,
        memory: &mut Memory,
        path: &str,
    ) -> Vec<DirEntryInfo> {
        let (off, len) = self.write_path(memory, PATH_A_OFF, path);
        let (n, count) = self
            .call(
                manager,
                memory,
                VFS_OP_READDIR,
                0,
                [off, len, DATA_OFF as u64, DATA_CAP as u64, 0, 0],
            )
            .expect("ReadDir failed");
        let mut raw = vec![0u8; n as usize];
        read_vmo(memory, &self.vmo_frames, DATA_OFF, &mut raw);
        let entries = decode_dir_entries(&raw);
        assert_eq!(entries.len() as u64, count);
        entries
    }

    fn open(&mut self, manager: &mut Manager, memory: &mut Memory, path: &str, flags: u32) -> u64 {
        let (off, len) = self.write_path(memory, PATH_A_OFF, path);
        let (fd, zero) = self
            .call(manager, memory, VFS_OP_OPEN, flags, [off, len, 0, 0, 0, 0])
            .expect("Open failed");
        assert_ne!(fd, 0);
        assert_eq!(zero, 0);
        fd
    }

    fn read_chunk(
        &mut self,
        manager: &mut Manager,
        memory: &mut Memory,
        fd: u64,
        out: &mut [u8],
    ) -> Result<usize, u32> {
        assert!(out.len() <= DATA_CAP);
        let (n, zero) = self.call(
            manager,
            memory,
            VFS_OP_READ,
            0,
            [fd, DATA_OFF as u64, out.len() as u64, 0, 0, 0],
        )?;
        assert_eq!(zero, 0);
        let count = n as usize;
        assert!(count <= out.len());
        if count > 0 {
            read_vmo(memory, &self.vmo_frames, DATA_OFF, &mut out[..count]);
        }
        Ok(count)
    }

    fn write_chunk(
        &mut self,
        manager: &mut Manager,
        memory: &mut Memory,
        fd: u64,
        data: &[u8],
        tick: u64,
    ) -> usize {
        assert!(data.len() <= DATA_CAP);
        write_vmo(memory, &self.vmo_frames, DATA_OFF, data);
        let (n, zero) = self
            .call(
                manager,
                memory,
                VFS_OP_WRITE,
                0,
                [fd, DATA_OFF as u64, data.len() as u64, tick, 0, 0],
            )
            .expect("Write failed");
        assert_eq!(zero, 0);
        n as usize
    }

    fn seek_start(
        &mut self,
        manager: &mut Manager,
        memory: &mut Memory,
        fd: u64,
        offset: u64,
    ) -> u64 {
        let (pos, zero) = self
            .call(
                manager,
                memory,
                VFS_OP_SEEK,
                SEEK_WHENCE_START,
                [fd, offset, 0, 0, 0, 0],
            )
            .expect("Seek failed");
        assert_eq!(zero, 0);
        pos
    }

    fn fsync(&mut self, manager: &mut Manager, memory: &mut Memory, fd: u64) {
        let out = self
            .call(manager, memory, VFS_OP_FSYNC, 0, [fd, 0, 0, 0, 0, 0])
            .expect("Fsync failed");
        assert_eq!(out, (0, 0));
    }

    fn close(&mut self, manager: &mut Manager, memory: &mut Memory, fd: u64) {
        let out = self
            .call(manager, memory, VFS_OP_CLOSE, 0, [fd, 0, 0, 0, 0, 0])
            .expect("Close failed");
        assert_eq!(out, (0, 0));
    }

    fn mkdir(&mut self, manager: &mut Manager, memory: &mut Memory, path: &str, tick: u64) -> u64 {
        let (off, len) = self.write_path(memory, PATH_A_OFF, path);
        let (ino, zero) = self
            .call(manager, memory, VFS_OP_MKDIR, 0, [off, len, tick, 0, 0, 0])
            .expect("Mkdir failed");
        assert_ne!(ino, 0);
        assert_eq!(zero, 0);
        ino
    }

    fn unlink(&mut self, manager: &mut Manager, memory: &mut Memory, path: &str, tick: u64) {
        let (off, len) = self.write_path(memory, PATH_A_OFF, path);
        let out = self
            .call(manager, memory, VFS_OP_UNLINK, 0, [off, len, tick, 0, 0, 0])
            .expect("Unlink failed");
        assert_eq!(out, (0, 0));
    }

    fn rmdir(&mut self, manager: &mut Manager, memory: &mut Memory, path: &str, tick: u64) {
        let (off, len) = self.write_path(memory, PATH_A_OFF, path);
        let out = self
            .call(manager, memory, VFS_OP_RMDIR, 0, [off, len, tick, 0, 0, 0])
            .expect("Rmdir failed");
        assert_eq!(out, (0, 0));
    }

    fn rename(
        &mut self,
        manager: &mut Manager,
        memory: &mut Memory,
        old_path: &str,
        new_path: &str,
        tick: u64,
    ) {
        let (o_off, o_len) = self.write_path(memory, PATH_A_OFF, old_path);
        let (n_off, n_len) = self.write_path(memory, PATH_B_OFF, new_path);
        let out = self
            .call(
                manager,
                memory,
                VFS_OP_RENAME,
                0,
                [o_off, o_len, n_off, n_len, tick, 0],
            )
            .expect("Rename failed");
        assert_eq!(out, (0, 0));
    }

    fn snap_create(
        &mut self,
        manager: &mut Manager,
        memory: &mut Memory,
        mount_path: &str,
        name: &str,
        tick: u64,
    ) -> (u64, u64) {
        let (p_off, p_len) = self.write_path(memory, PATH_A_OFF, mount_path);
        let (n_off, n_len) = self.write_path(memory, PATH_B_OFF, name);
        let (id, generation) = self
            .call(
                manager,
                memory,
                VFS_OP_SNAP_CREATE,
                0,
                [p_off, p_len, n_off, n_len, tick, 0],
            )
            .expect("SnapCreate failed");
        assert_ne!(id, 0);
        assert_ne!(generation, 0);
        (id, generation)
    }

    fn snap_list(
        &mut self,
        manager: &mut Manager,
        memory: &mut Memory,
        mount_path: &str,
    ) -> Vec<SnapshotEntryInfo> {
        let (p_off, p_len) = self.write_path(memory, PATH_A_OFF, mount_path);
        let (n, count) = self
            .call(
                manager,
                memory,
                VFS_OP_SNAP_LIST,
                0,
                [p_off, p_len, DATA_OFF as u64, DATA_CAP as u64, 0, 0],
            )
            .expect("SnapList failed");
        let mut raw = vec![0u8; n as usize];
        read_vmo(memory, &self.vmo_frames, DATA_OFF, &mut raw);
        let snaps = decode_snapshot_list(&raw);
        assert_eq!(snaps.len() as u64, count);
        snaps
    }

    fn snap_rollback(
        &mut self,
        manager: &mut Manager,
        memory: &mut Memory,
        mount_path: &str,
        name: &str,
        tick: u64,
    ) {
        let (p_off, p_len) = self.write_path(memory, PATH_A_OFF, mount_path);
        let (n_off, n_len) = self.write_path(memory, PATH_B_OFF, name);
        let out = self
            .call(
                manager,
                memory,
                VFS_OP_SNAP_ROLLBACK,
                0,
                [p_off, p_len, n_off, n_len, tick, 0],
            )
            .expect("SnapRollback failed");
        assert_eq!(out, (0, 0));
    }

    fn snap_delete(
        &mut self,
        manager: &mut Manager,
        memory: &mut Memory,
        mount_path: &str,
        name: &str,
    ) {
        let (p_off, p_len) = self.write_path(memory, PATH_A_OFF, mount_path);
        let (n_off, n_len) = self.write_path(memory, PATH_B_OFF, name);
        let out = self
            .call(
                manager,
                memory,
                VFS_OP_SNAP_DELETE,
                0,
                [p_off, p_len, n_off, n_len, 0, 0],
            )
            .expect("SnapDelete failed");
        assert_eq!(out, (0, 0));
    }

    fn snap_diff(
        &mut self,
        manager: &mut Manager,
        memory: &mut Memory,
        mount_path: &str,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Vec<DiffEntryInfo> {
        let (_, p_len) = self.write_path(memory, PATH_A_OFF, mount_path);
        let path_word = pack_slice32(PATH_A_OFF, p_len as usize);
        let mut flags = 0u32;
        let from_word = if let Some(name) = from {
            flags |= SNAP_DIFF_FLAG_HAS_FROM;
            let (_, len) = self.write_path(memory, PATH_B_OFF, name);
            pack_slice32(PATH_B_OFF, len as usize)
        } else {
            0
        };
        let to_word = if let Some(name) = to {
            flags |= SNAP_DIFF_FLAG_HAS_TO;
            let offset = PATH_B_OFF + 512;
            let (_, len) = self.write_path(memory, offset, name);
            pack_slice32(offset, len as usize)
        } else {
            0
        };
        let (n, count) = self
            .call(
                manager,
                memory,
                VFS_OP_SNAP_DIFF,
                flags,
                [
                    path_word,
                    from_word,
                    to_word,
                    DATA_OFF as u64,
                    DATA_CAP as u64,
                    0,
                ],
            )
            .expect("SnapDiff failed");
        let mut raw = vec![0u8; n as usize];
        read_vmo(memory, &self.vmo_frames, DATA_OFF, &mut raw);
        let diffs = decode_diff_entries(&raw);
        assert_eq!(diffs.len() as u64, count);
        diffs
    }

    fn read_small_file(
        &mut self,
        manager: &mut Manager,
        memory: &mut Memory,
        path: &str,
    ) -> Vec<u8> {
        let fd = self.open(manager, memory, path, OPEN_READ);
        let mut content = Vec::new();
        let mut chunk = vec![0u8; 4096];
        loop {
            let n = self
                .read_chunk(manager, memory, fd, &mut chunk)
                .expect("read_small_file chunk failed");
            if n == 0 {
                break;
            }
            content.extend_from_slice(&chunk[..n]);
        }
        self.close(manager, memory, fd);
        content
    }

    fn write_small_file(
        &mut self,
        manager: &mut Manager,
        memory: &mut Memory,
        path: &str,
        data: &[u8],
        tick: u64,
    ) {
        let fd = self.open(
            manager,
            memory,
            path,
            OPEN_WRITE | OPEN_CREATE | OPEN_TRUNCATE,
        );
        let written = self.write_chunk(manager, memory, fd, data, tick);
        assert_eq!(written, data.len());
        self.fsync(manager, memory, fd);
        self.close(manager, memory, fd);
    }
}

fn verify_big_file(vfs: &mut VfsClient, manager: &mut Manager, memory: &mut Memory) {
    let stat = vfs
        .stat(manager, memory, "/data/big.bin")
        .expect("stat /data/big.bin");
    assert_eq!(stat.kind, FILE_KIND_FILE);
    assert_eq!(stat.size as usize, BIG_FILE_BYTES);

    let fd = vfs.open(manager, memory, "/data/big.bin", OPEN_READ);
    let mut observed = vec![0u8; DATA_CAP];
    let mut expected = vec![0u8; DATA_CAP];
    let mut offset = 0usize;
    while offset < BIG_FILE_BYTES {
        let n = vfs
            .read_chunk(manager, memory, fd, &mut observed)
            .expect("read /data/big.bin chunk");
        assert!(n > 0, "unexpected EOF in /data/big.bin at offset {offset}");
        fill_big_chunk(offset, &mut expected[..n]);
        assert_eq!(
            &observed[..n],
            &expected[..n],
            "/data/big.bin mismatch at offset {offset}"
        );
        offset += n;
    }
    assert_eq!(offset, BIG_FILE_BYTES);
    assert_eq!(
        vfs.read_chunk(manager, memory, fd, &mut observed[..64])
            .expect("EOF read on /data/big.bin"),
        0
    );
    vfs.close(manager, memory, fd);
}

#[allow(clippy::too_many_arguments)]
fn run_disk_probe(
    vfs: &mut VfsClient,
    manager: &mut Manager,
    memory: &mut Memory,
    client_vmo: u64,
    magic_seed: u64,
    challenge_seed: u64,
    heap_len: u64,
    run_negative_checks: bool,
) {
    let stat = vfs
        .stat(manager, memory, "/bin/disk-probe.elf")
        .expect("stat /bin/disk-probe.elf");
    assert_eq!(stat.kind, FILE_KIND_FILE);
    assert!(stat.size > 64, "disk-probe.elf unexpectedly small");
    let elf_len = usize::try_from(stat.size).expect("disk-probe.elf fits usize");
    let elf_pages = stat.size.div_ceil(PAGE_BYTES as u64);

    let elf_frames = memory
        .alloc_vmo_frames(elf_pages)
        .expect("allocate disk-probe ELF VMO frames");
    let elf_vmo = manager
        .vmos
        .create(CLIENT_OWNER, elf_frames.clone())
        .expect("register disk-probe ELF VMO");

    // Read `/bin/disk-probe.elf` completely from RusticFS over Ring-3 VFS into `elf_vmo`.
    let fd = vfs.open(manager, memory, "/bin/disk-probe.elf", OPEN_READ);
    let mut chunk = vec![0u8; DATA_CAP];
    let mut total_read = 0usize;
    loop {
        let want = DATA_CAP.min(elf_len - total_read);
        if want == 0 {
            assert_eq!(
                vfs.read_chunk(manager, memory, fd, &mut chunk[..64])
                    .expect("EOF read on disk-probe.elf"),
                0
            );
            break;
        }
        let n = vfs
            .read_chunk(manager, memory, fd, &mut chunk[..want])
            .expect("read disk-probe.elf chunk");
        assert!(n > 0, "unexpected EOF reading /bin/disk-probe.elf");
        write_vmo(memory, &elf_frames, total_read, &chunk[..n]);
        total_read += n;
    }
    assert_eq!(total_read, elf_len);
    vfs.close(manager, memory, fd);

    if run_negative_checks {
        // Out-of-bounds byte_len exceeds VMO capacity -> Size.
        assert_eq!(
            manager.operation(
                [
                    rt_abi::SPAWN_ELF_VMO,
                    elf_vmo,
                    elf_pages * PAGE_BYTES as u64 + 1,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                memory,
            ),
            Err(rt_abi::Error::Size)
        );
        // Non-existent VMO handle -> NotFound.
        assert_eq!(
            manager.operation(
                [rt_abi::SPAWN_ELF_VMO, 0x0200_ffff, 64, 0, 0, 0, 0, 0],
                memory,
            ),
            Err(rt_abi::Error::NotFound)
        );
        // Non-ELF payload (`client_vmo` page 0 holds ASCII path strings) -> Invalid.
        assert_eq!(
            manager.operation(
                [rt_abi::SPAWN_ELF_VMO, client_vmo, 4096, 0, 0, 0, 0, 0],
                memory,
            ),
            Err(rt_abi::Error::Invalid)
        );
    }

    // Spawn dormant child from the disk-loaded VMO via the real `SPAWN_ELF_VMO` control path.
    let spawn_out = manager
        .operation(
            [
                rt_abi::SPAWN_ELF_VMO,
                elf_vmo,
                elf_len as u64,
                0,
                0,
                0,
                0,
                0,
            ],
            memory,
        )
        .expect("SPAWN_ELF_VMO /bin/disk-probe.elf");
    let probe_pid = Pid(spawn_out[0]);
    assert_eq!(manager.state(probe_pid).unwrap(), State::Dormant);
    {
        let record = manager.process(probe_pid).unwrap();
        assert_eq!(record.parent, CLIENT_OWNER);
        assert_eq!(record.program, u64::MAX);
        assert!(!record.allow_device);
    }

    // Free the source ELF VMO immediately to confirm the spawned image is independent.
    if let Some(freed) = manager.vmos.close(CLIENT_OWNER, elf_vmo).unwrap() {
        memory.release_vmo_frames(&freed);
    }

    let (host_probe_ep, child_probe_ep) = manager
        .broker
        .connect(CLIENT_OWNER, probe_pid.0)
        .expect("connect test client and disk-probe");
    manager
        .operation(
            [
                rt_abi::START,
                probe_pid.0,
                child_probe_ep,
                CLIENT_OWNER,
                magic_seed,
                0,
                0,
                0,
            ],
            memory,
        )
        .expect("START disk-probe");

    // Send challenge and validate Ring-3 heap + PID + FNV-1a checksum reply.
    let corr = 0xD15C_0001u64 ^ magic_seed;
    let challenge = encode_ipc_request(
        corr,
        [PROBE_OP_CHALLENGE, challenge_seed, heap_len, 0, 0, 0, 0, 0],
    );
    manager
        .broker
        .send(CLIENT_OWNER, host_probe_ep, &challenge)
        .expect("send disk-probe challenge");

    let mut reply_words = None;
    for _ in 0..STEP_BUDGET {
        if let Ok(message) = manager.broker.peek(CLIENT_OWNER, host_probe_ep) {
            assert_eq!(message.length(), ipc_abi::MAX_MESSAGE);
            let raw = message.encode();
            manager
                .broker
                .consume(CLIENT_OWNER, host_probe_ep)
                .expect("consume disk-probe reply");
            assert_eq!(read_u64(&raw, 8), corr, "mismatched disk-probe correlation");
            reply_words =
                Some(rt_abi::decode(&raw[ipc_abi::HEADER..]).expect("decode disk-probe reply"));
            break;
        }
        if matches!(manager.state(probe_pid).unwrap(), State::Exited(_)) {
            panic!(
                "disk-probe exited before replying: {:?}",
                manager.state(probe_pid)
            );
        }
        if manager.step(memory).unwrap().is_none() {
            let guard = crate::arch::interrupts::Mask::acquire();
            guard.sleep();
        }
    }
    let reply = reply_words.expect("disk-probe reply timed out");
    let expected_sum =
        expected_probe_checksum(magic_seed, challenge_seed, probe_pid.0, heap_len as usize);
    assert_eq!(
        reply,
        [
            PROBE_STATUS_OK,
            probe_pid.0,
            expected_sum,
            heap_len,
            0,
            0,
            0,
            0,
        ],
        "disk-probe challenge/response checksum mismatch"
    );

    // Wait for clean exit and reap via the real `REAP` control op.
    let mut exited = false;
    for _ in 0..STEP_BUDGET {
        if matches!(manager.state(probe_pid).unwrap(), State::Exited(_)) {
            exited = true;
            break;
        }
        if manager.step(memory).unwrap().is_none() {
            let guard = crate::arch::interrupts::Mask::acquire();
            guard.sleep();
        }
    }
    assert!(exited, "disk-probe failed to exit within budget");
    manager.broker.close(CLIENT_OWNER, host_probe_ep).unwrap();
    let reap_out = manager
        .operation([rt_abi::REAP, probe_pid.0, 0, 0, 0, 0, 0, 0], memory)
        .expect("REAP disk-probe");
    assert_eq!(
        (reap_out[0], reap_out[1]),
        (1, 0),
        "disk-probe exit code != 0"
    );
}

fn drive_both_to_exit(manager: &mut Manager, memory: &mut Memory, vfs_pid: Pid, blk_pid: Pid) {
    let mut idle_waits = 0u32;
    for _ in 0..STEP_BUDGET {
        let vfs_done = matches!(manager.state(vfs_pid).unwrap(), State::Exited(_));
        let blk_done = matches!(manager.state(blk_pid).unwrap(), State::Exited(_));
        if vfs_done && blk_done {
            return;
        }
        if manager.step(memory).unwrap().is_none() {
            idle_waits += 1;
            assert!(
                idle_waits <= 500,
                "vfs-srv/virtio-blk-drv stalled during clean shutdown"
            );
            let guard = crate::arch::interrupts::Mask::acquire();
            guard.sleep();
        }
    }
    panic!(
        "vfs-srv/virtio-blk-drv did not exit cleanly: vfs={:?} blk={:?}",
        manager.state(vfs_pid),
        manager.state(blk_pid)
    );
}

pub(crate) fn verify(memory: &mut Memory, mcfg: Vec<McfgEntry>) {
    // Enumerate PCIe devices before recording `before` so permanent ECAM bus
    // mappings in PML4 slot 480 do not pollute frame leak accounting.
    let pci_devices = pcie::enumerate(memory, &mcfg);
    let before = memory.free_frames();

    let mut manager = Manager::new();
    manager.attach_pci(pci_devices, mcfg);
    manager.session.supervisor = CLIENT_OWNER;

    // Launch Ring-3 `virtio-blk-drv` (with CAP_DEVICE) and `vfs-srv` (WITHOUT CAP_DEVICE).
    let blk_pid = catalog::launch(&mut manager, memory, rt_abi::VIRTIO_BLK_DRV)
        .expect("launch virtio-blk-drv");
    assert!(manager.process(blk_pid).unwrap().allow_device);

    let vfs_pid = catalog::launch(&mut manager, memory, rt_abi::VFS_SRV).expect("launch vfs-srv");
    assert!(
        !manager.process(vfs_pid).unwrap().allow_device,
        "vfs-srv must never receive CAP_DEVICE"
    );

    let (vfs_blk_ep, blk_srv_ep) = manager
        .connect(vfs_pid, blk_pid)
        .expect("connect vfs-srv and virtio-blk-drv");
    let (client_ep, vfs_client_ep) = manager
        .broker
        .connect(CLIENT_OWNER, vfs_pid.0)
        .expect("connect test client and vfs-srv");

    manager.bootstrap(blk_pid, [blk_srv_ep, 0, 0]);
    manager.bootstrap(vfs_pid, [vfs_blk_ep, blk_pid.0, vfs_client_ep]);

    // Allocate shared 17-page (68 KiB) client <-> vfs-srv VMO and attach it.
    let vmo_frames = memory
        .alloc_vmo_frames(VFS_VMO_PAGES)
        .expect("allocate VFS shared VMO frames");
    let client_vmo = manager
        .vmos
        .create(CLIENT_OWNER, vmo_frames.clone())
        .expect("register VFS client VMO");
    let peer_vmo = manager
        .vmos
        .share(
            CLIENT_OWNER,
            client_vmo,
            vfs_pid.0,
            vmo_abi::RIGHT_READ | vmo_abi::RIGHT_WRITE | vmo_abi::RIGHT_MAP,
        )
        .expect("share VFS VMO with vfs-srv");

    let mut vfs = VfsClient {
        vfs_pid,
        blk_pid,
        client_ep,
        vmo_frames,
        next_id: 1,
    };
    vfs.attach_vmo(&mut manager, memory, peer_vmo);

    // Detect Phase 1 vs Phase 2 via `/data/phase1.ok`.
    let (phase, corrupt_rejected) = match vfs.stat(&mut manager, memory, "/data/phase1.ok") {
        Err(VFS_ERR_NOT_FOUND) => {
            // --- Phase 1: pre-seeded reads, disk-ELF64 spawn, 1 MiB write, TmpFs, CoW rollback ---
            let root_stat = vfs.stat(&mut manager, memory, "/").expect("stat /");
            assert_eq!(root_stat.kind, FILE_KIND_DIR);
            assert_ne!(root_stat.ino, 0);

            let root_entries = vfs.readdir(&mut manager, memory, "/");
            assert!(
                root_entries
                    .iter()
                    .any(|e| e.name == "bin" && e.kind == FILE_KIND_DIR)
            );
            assert!(
                root_entries
                    .iter()
                    .any(|e| e.name == "seed" && e.kind == FILE_KIND_DIR)
            );
            assert!(
                root_entries
                    .iter()
                    .any(|e| e.name == "corrupt" && e.kind == FILE_KIND_DIR)
            );

            let bin_entries = vfs.readdir(&mut manager, memory, "/bin");
            assert!(
                bin_entries
                    .iter()
                    .any(|e| e.name == "disk-probe.elf" && e.kind == FILE_KIND_FILE && e.size > 64)
            );

            let welcome = vfs.read_small_file(&mut manager, memory, "/seed/welcome.txt");
            assert_eq!(welcome.as_slice(), WELCOME_SEED, "welcome seed mismatch");

            // Confirm `/corrupt/victim.bin` is intact on Boot 1 before host bit-flip.
            let victim = vfs.read_small_file(&mut manager, memory, "/corrupt/victim.bin");
            assert_eq!(victim, victim_expected_block(), "victim seed mismatch");

            // Execute disk-loaded `/bin/disk-probe.elf` through `SPAWN_ELF_VMO`.
            run_disk_probe(
                &mut vfs,
                &mut manager,
                memory,
                client_vmo,
                0x5255_5354_4943_4d32,
                0x1122_3344_5566_7788,
                1024,
                true,
            );

            // Create `/data` and stream 1 MiB (`1_048_576` bytes) into `/data/big.bin`.
            vfs.mkdir(&mut manager, memory, "/data", 10);
            let big_fd = vfs.open(
                &mut manager,
                memory,
                "/data/big.bin",
                OPEN_READ | OPEN_WRITE | OPEN_CREATE | OPEN_TRUNCATE,
            );
            let mut chunk = vec![0u8; DATA_CAP];
            let mut written = 0usize;
            while written < BIG_FILE_BYTES {
                fill_big_chunk(written, &mut chunk);
                let n = vfs.write_chunk(&mut manager, memory, big_fd, &chunk, 20);
                assert_eq!(n, DATA_CAP);
                written += n;
            }
            vfs.fsync(&mut manager, memory, big_fd);
            vfs.close(&mut manager, memory, big_fd);
            verify_big_file(&mut vfs, &mut manager, memory);

            // Exercise `/tmp` (`TmpFs`) alongside `/` (`RusticFS`), including rename/unlink/rmdir.
            let tmp_fd = vfs.open(
                &mut manager,
                memory,
                "/tmp/scratch.txt",
                OPEN_READ | OPEN_WRITE | OPEN_CREATE | OPEN_TRUNCATE,
            );
            let tmp_msg = b"rustic-tmpfs-phase1\n";
            assert_eq!(
                vfs.write_chunk(&mut manager, memory, tmp_fd, tmp_msg, 30),
                tmp_msg.len()
            );
            assert_eq!(vfs.seek_start(&mut manager, memory, tmp_fd, 0), 0);
            let mut tmp_back = [0u8; 32];
            let tmp_n = vfs
                .read_chunk(&mut manager, memory, tmp_fd, &mut tmp_back)
                .expect("read /tmp/scratch.txt");
            assert_eq!(&tmp_back[..tmp_n], tmp_msg);
            vfs.close(&mut manager, memory, tmp_fd);

            vfs.mkdir(&mut manager, memory, "/tmp/sub", 31);
            vfs.write_small_file(&mut manager, memory, "/tmp/sub/a.txt", b"rename-ok", 32);
            vfs.rename(&mut manager, memory, "/tmp/sub/a.txt", "/tmp/sub/b.txt", 33);
            assert_eq!(
                vfs.read_small_file(&mut manager, memory, "/tmp/sub/b.txt"),
                b"rename-ok"
            );
            vfs.unlink(&mut manager, memory, "/tmp/sub/b.txt", 34);
            vfs.rmdir(&mut manager, memory, "/tmp/sub", 35);

            let root_fs = vfs.statfs(&mut manager, memory, "/");
            assert_eq!(root_fs.block_size, PAGE_BYTES as u32);
            assert!(root_fs.total_blocks > 0 && root_fs.used_blocks > 0 && root_fs.free_blocks > 0);
            let tmp_fs = vfs.statfs(&mut manager, memory, "/tmp");
            assert_eq!(tmp_fs.block_size, PAGE_BYTES as u32);
            assert!(tmp_fs.total_blocks > 0);

            // Exercise O(1) CoW snapshot -> mutate -> SnapDiff -> SnapRollback -> verify restoration.
            vfs.snap_create(&mut manager, memory, "/", "snap-clean", 40);
            vfs.write_small_file(
                &mut manager,
                memory,
                "/seed/welcome.txt",
                b"mutated-before-rollback\n",
                41,
            );
            vfs.write_small_file(&mut manager, memory, "/data/ephemeral.txt", b"temp", 42);

            let diffs = vfs.snap_diff(&mut manager, memory, "/", Some("snap-clean"), None);
            assert!(
                !diffs.is_empty(),
                "SnapDiff must report post-snapshot mutations"
            );
            assert!(diffs.iter().any(|d| {
                d.path == "/data/ephemeral.txt"
                    && d.kind == DIFF_ADDED
                    && d.file_kind == FILE_KIND_FILE
            }));
            assert!(diffs.iter().any(|d| {
                d.path == "/seed/welcome.txt"
                    && d.kind == DIFF_MODIFIED
                    && d.file_kind == FILE_KIND_FILE
            }));

            vfs.snap_rollback(&mut manager, memory, "/", "snap-clean", 43);
            assert_eq!(
                vfs.stat(&mut manager, memory, "/data/ephemeral.txt")
                    .unwrap_err(),
                VFS_ERR_NOT_FOUND,
                "rollback must remove /data/ephemeral.txt"
            );
            assert_eq!(
                vfs.read_small_file(&mut manager, memory, "/seed/welcome.txt")
                    .as_slice(),
                WELCOME_SEED,
                "rollback must restore /seed/welcome.txt"
            );
            let big_stat_after = vfs
                .stat(&mut manager, memory, "/data/big.bin")
                .expect("stat /data/big.bin after rollback");
            assert_eq!(big_stat_after.size as usize, BIG_FILE_BYTES);
            vfs.snap_delete(&mut manager, memory, "/", "snap-clean");

            // Mark Phase 1 complete and persist named snapshot `snap-v1`.
            vfs.write_small_file(&mut manager, memory, "/data/phase1.ok", PHASE1_MARKER, 50);
            let (snap_v1_id, _) = vfs.snap_create(&mut manager, memory, "/", "snap-v1", 51);
            let snaps = vfs.snap_list(&mut manager, memory, "/");
            assert!(
                snaps
                    .iter()
                    .any(|s| s.name == "snap-v1" && s.id == snap_v1_id)
            );
            let final_fs = vfs.statfs(&mut manager, memory, "/");
            assert_eq!(final_fs.snapshot_count, 1);

            (1u8, 0u8)
        }
        Ok(marker_stat) => {
            // --- Phase 2: separate VM boot verifying persistence, disk ELF, TmpFs, CRC32C rejection ---
            assert_eq!(marker_stat.kind, FILE_KIND_FILE);
            assert_eq!(
                vfs.read_small_file(&mut manager, memory, "/data/phase1.ok")
                    .as_slice(),
                PHASE1_MARKER
            );
            assert_eq!(
                vfs.read_small_file(&mut manager, memory, "/seed/welcome.txt")
                    .as_slice(),
                WELCOME_SEED
            );

            // Verify full 1 MiB `/data/big.bin` persisted intact across reboot.
            verify_big_file(&mut vfs, &mut manager, memory);

            // Verify `snap-v1` persisted across reboot.
            let snaps = vfs.snap_list(&mut manager, memory, "/");
            assert!(
                snaps.iter().any(|s| s.name == "snap-v1" && s.id != 0),
                "snapshot snap-v1 missing after reboot"
            );

            // Re-read `/bin/disk-probe.elf` from RusticFS and execute via `SPAWN_ELF_VMO`.
            run_disk_probe(
                &mut vfs,
                &mut manager,
                memory,
                client_vmo,
                0x5255_5354_4943_4d33,
                0x99AA_BBCC_DDEE_FF01,
                2048,
                false,
            );

            // Verify `/tmp` (`TmpFs`) started fresh on Boot 2 and works cleanly.
            assert_eq!(
                vfs.stat(&mut manager, memory, "/tmp/scratch.txt")
                    .unwrap_err(),
                VFS_ERR_NOT_FOUND
            );
            vfs.write_small_file(
                &mut manager,
                memory,
                "/tmp/boot2.txt",
                b"rustic-tmpfs-phase2\n",
                60,
            );
            assert_eq!(
                vfs.read_small_file(&mut manager, memory, "/tmp/boot2.txt"),
                b"rustic-tmpfs-phase2\n"
            );

            // Attempt to read host-corrupted `/corrupt/victim.bin` -> MUST fail with `VfsError::Checksum` (3).
            let victim_fd = vfs.open(&mut manager, memory, "/corrupt/victim.bin", OPEN_READ);
            let mut victim_buf = vec![0u8; PAGE_BYTES];
            let err = vfs
                .read_chunk(&mut manager, memory, victim_fd, &mut victim_buf)
                .expect_err("corrupted /corrupt/victim.bin must fail CRC32C check");
            assert_eq!(
                err, VFS_ERR_CHECKSUM,
                "expected VfsError::Checksum (3), got {err}"
            );
            vfs.close(&mut manager, memory, victim_fd);

            // Exercise a Phase 2 snapshot rollback cycle so `snap_rollback=1` holds on Boot 2 as well.
            vfs.snap_create(&mut manager, memory, "/", "snap-p2", 70);
            vfs.write_small_file(&mut manager, memory, "/data/p2_ephemeral.txt", b"p2", 71);
            let diffs = vfs.snap_diff(&mut manager, memory, "/", Some("snap-p2"), None);
            assert!(diffs.iter().any(|d| d.path == "/data/p2_ephemeral.txt"));
            vfs.snap_rollback(&mut manager, memory, "/", "snap-p2", 72);
            assert_eq!(
                vfs.stat(&mut manager, memory, "/data/p2_ephemeral.txt")
                    .unwrap_err(),
                VFS_ERR_NOT_FOUND
            );
            vfs.snap_delete(&mut manager, memory, "/", "snap-p2");

            (2u8, 1u8)
        }
        Err(other) => panic!("unexpected Stat(/data/phase1.ok) status code: {other}"),
    };

    // Clean shutdown: closing `client_ep` signals `vfs-srv` to sync `/`, release its
    // client VMO, send `OP_EXIT` to `virtio-blk-drv`, and exit cleanly with code 0.
    manager.broker.close(CLIENT_OWNER, client_ep).unwrap();
    drive_both_to_exit(&mut manager, memory, vfs_pid, blk_pid);

    assert_eq!(
        manager.wait(memory, vfs_pid).unwrap(),
        Some(Exit::Code(0)),
        "vfs-srv did not exit cleanly with code 0"
    );
    assert_eq!(
        manager.wait(memory, blk_pid).unwrap(),
        Some(Exit::Code(0)),
        "virtio-blk-drv did not exit cleanly with code 0"
    );

    if let Some(freed) = manager.vmos.close(CLIENT_OWNER, client_vmo).unwrap() {
        memory.release_vmo_frames(&freed);
    }
    manager.broker.close_owner(CLIENT_OWNER);

    assert_eq!(manager.broker.counts(), (0, 0), "IPC leak in mode=vfs");
    assert_eq!(
        manager.vmos.live_counts(),
        (0, 0, 0),
        "VMO leak in mode=vfs"
    );
    assert_eq!(
        manager.hw.live_counts(),
        (0, 0, 0),
        "HW cap leak in mode=vfs"
    );
    assert_eq!(
        memory.free_frames(),
        before,
        "physical frame leak detected in mode=vfs"
    );

    let mut serial = Serial::take().expect("vfs diagnostic owner");
    writeln!(
        serial,
        "RUSTIC VFS verified=1 phase={phase} disk_elf=1 big_bytes={BIG_FILE_BYTES} snap_rollback=1 tmpfs=1 corrupt_rejected={corrupt_rejected} free_before={before} free_after={}",
        memory.free_frames()
    )
    .unwrap();
    serial.flush();
}
