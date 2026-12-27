// SPDX-License-Identifier: Apache-2.0
//! Versioned 64-byte (`[u64; 8]`) VFS IPC control-frame codec and shared-VMO payload codecs.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use rustic_rusticfs::{DiffEntry, DiffKind, DirEntry, FileKind, FsStats, SnapshotInfo, Stat};

use crate::cap::VfsRights;
use crate::error::VfsError;
use crate::mount::{Fd, OpenFlags, SeekFrom};

/// Current binary VFS IPC wire protocol version.
pub const VFS_WIRE_VERSION: u16 = 1;
/// Size of one RusticOS IPC control frame in bytes (`[u64; 8]`).
pub const VFS_FRAME_BYTES: usize = 64;
/// Fixed encoded byte length of [`Stat`] in a shared VMO buffer.
pub const STAT_ENCODED_LEN: usize = 64;
/// Fixed encoded byte length of [`FsStats`] in a shared VMO buffer.
pub const FS_STATS_ENCODED_LEN: usize = 40;

const SEEK_WHENCE_START: u32 = 0;
const SEEK_WHENCE_CURRENT: u32 = 1;
const SEEK_WHENCE_END: u32 = 2;

const SNAP_DIFF_FLAG_HAS_FROM: u32 = 1 << 0;
const SNAP_DIFF_FLAG_HAS_TO: u32 = 1 << 1;
const SNAP_DIFF_FLAGS_MASK: u32 = SNAP_DIFF_FLAG_HAS_FROM | SNAP_DIFF_FLAG_HAS_TO;

const DIR_ENTRY_MIN_LEN: usize = 20;
const SNAP_INFO_MIN_LEN: usize = 36;
const DIFF_ENTRY_MIN_LEN: usize = 12;

/// Errors returned while encoding or decoding VFS wire frames or VMO payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    FrameSize,
    BadVersion,
    InvalidOp,
    InvalidFlags,
    NonZeroPadding,
    InvalidStatus,
    InvalidValue,
    Truncated,
    TrailingBytes,
    InvalidUtf8,
    TooLarge,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::FrameSize => "invalid ipc frame size",
            Self::BadVersion => "unsupported wire version",
            Self::InvalidOp => "unknown vfs opcode",
            Self::InvalidFlags => "invalid request flags",
            Self::NonZeroPadding => "non-zero reserved padding",
            Self::InvalidStatus => "unknown reply status code",
            Self::InvalidValue => "invalid wire enum or field value",
            Self::Truncated => "truncated vmo payload",
            Self::TrailingBytes => "unexpected trailing payload bytes",
            Self::InvalidUtf8 => "invalid utf-8 string in payload",
            Self::TooLarge => "payload exceeds wire length limits",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for WireError {}

/// Wire opcodes for the VFS IPC service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum VfsOp {
    AttachVmo = 1,
    Open = 2,
    Read = 3,
    Write = 4,
    Seek = 5,
    Close = 6,
    Stat = 7,
    ReadDir = 8,
    Mkdir = 9,
    Unlink = 10,
    Rmdir = 11,
    Rename = 12,
    Fsync = 13,
    StatFs = 14,
    SnapCreate = 15,
    SnapList = 16,
    SnapRollback = 17,
    SnapDelete = 18,
    SnapDiff = 19,
    AddClient = 20,
    SyncPath = 21,
    MountFat32 = 22,
    VaultUnlock = 23,
    VaultLock = 24,
    VaultStatus = 25,
    Unmount = 26,
    Symlink = 27,
    Readlink = 28,
    Hardlink = 29,
    Lstat = 30,
    Trim = 31,
    BranchCreate = 32,
    BranchList = 33,
    BranchInfo = 34,
    BranchChanges = 35,
    BranchSeal = 36,
    BranchUnseal = 37,
    BranchMerge = 38,
    BranchRefresh = 39,
    BranchUndo = 40,
    BranchDrop = 41,
}

impl VfsOp {
    /// Decodes a raw 16-bit opcode discriminant.
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            1 => Some(Self::AttachVmo),
            2 => Some(Self::Open),
            3 => Some(Self::Read),
            4 => Some(Self::Write),
            5 => Some(Self::Seek),
            6 => Some(Self::Close),
            7 => Some(Self::Stat),
            8 => Some(Self::ReadDir),
            9 => Some(Self::Mkdir),
            10 => Some(Self::Unlink),
            11 => Some(Self::Rmdir),
            12 => Some(Self::Rename),
            13 => Some(Self::Fsync),
            14 => Some(Self::StatFs),
            15 => Some(Self::SnapCreate),
            16 => Some(Self::SnapList),
            17 => Some(Self::SnapRollback),
            18 => Some(Self::SnapDelete),
            19 => Some(Self::SnapDiff),
            20 => Some(Self::AddClient),
            21 => Some(Self::SyncPath),
            22 => Some(Self::MountFat32),
            23 => Some(Self::VaultUnlock),
            24 => Some(Self::VaultLock),
            25 => Some(Self::VaultStatus),
            26 => Some(Self::Unmount),
            27 => Some(Self::Symlink),
            28 => Some(Self::Readlink),
            29 => Some(Self::Hardlink),
            30 => Some(Self::Lstat),
            31 => Some(Self::Trim),
            32 => Some(Self::BranchCreate),
            33 => Some(Self::BranchList),
            34 => Some(Self::BranchInfo),
            35 => Some(Self::BranchChanges),
            36 => Some(Self::BranchSeal),
            37 => Some(Self::BranchUnseal),
            38 => Some(Self::BranchMerge),
            39 => Some(Self::BranchRefresh),
            40 => Some(Self::BranchUndo),
            41 => Some(Self::BranchDrop),
            _ => None,
        }
    }
}

/// Compact `(offset, len)` byte slice descriptor inside an attached shared VMO.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmoSlice32 {
    pub offset: u32,
    pub len: u32,
}

impl VmoSlice32 {
    /// Packs `(offset, len)` into one 64-bit IPC word (`offset` in low 32 bits, `len` in high 32).
    pub const fn pack(self) -> u64 {
        (self.offset as u64) | ((self.len as u64) << 32)
    }

    /// Unpacks one 64-bit IPC word into `(offset, len)`.
    pub const fn unpack(word: u64) -> Self {
        Self {
            offset: (word & 0xFFFF_FFFF) as u32,
            len: (word >> 32) as u32,
        }
    }
}

/// Decoded 64-byte VFS IPC request control frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VfsRequest {
    pub request_id: u64,
    pub payload: RequestPayload,
}

/// Operation-specific request payload carried inside a [`VfsRequest`] control frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestPayload {
    AttachVmo {
        vmo_handle: u64,
        vmo_bytes: u64,
    },
    Open {
        path_offset: u64,
        path_len: u64,
        flags: OpenFlags,
    },
    Read {
        fd: Fd,
        vmo_offset: u64,
        len: u64,
    },
    Write {
        fd: Fd,
        vmo_offset: u64,
        len: u64,
        tick: u64,
    },
    Seek {
        fd: Fd,
        pos: SeekFrom,
    },
    Close {
        fd: Fd,
    },
    Stat {
        path_offset: u64,
        path_len: u64,
        out_offset: u64,
        out_capacity: u64,
    },
    ReadDir {
        path_offset: u64,
        path_len: u64,
        out_offset: u64,
        out_capacity: u64,
    },
    Mkdir {
        path_offset: u64,
        path_len: u64,
        tick: u64,
    },
    Unlink {
        path_offset: u64,
        path_len: u64,
        tick: u64,
    },
    Rmdir {
        path_offset: u64,
        path_len: u64,
        tick: u64,
    },
    Rename {
        old_offset: u64,
        old_len: u64,
        new_offset: u64,
        new_len: u64,
        tick: u64,
    },
    Fsync {
        fd: Fd,
    },
    StatFs {
        path_offset: u64,
        path_len: u64,
        out_offset: u64,
        out_capacity: u64,
    },
    SnapCreate {
        path_offset: u64,
        path_len: u64,
        name_offset: u64,
        name_len: u64,
        tick: u64,
    },
    SnapList {
        path_offset: u64,
        path_len: u64,
        out_offset: u64,
        out_capacity: u64,
    },
    SnapRollback {
        path_offset: u64,
        path_len: u64,
        name_offset: u64,
        name_len: u64,
        tick: u64,
    },
    SnapDelete {
        path_offset: u64,
        path_len: u64,
        name_offset: u64,
        name_len: u64,
    },
    SnapDiff {
        path: VmoSlice32,
        from: Option<VmoSlice32>,
        to: Option<VmoSlice32>,
        out_offset: u64,
        out_capacity: u64,
    },
    AddClient {
        endpoint_token: u64,
        client_pid: u64,
        rights: u64,
        prefix_offset: u64,
        prefix_len: u64,
    },
    SyncPath {
        path_offset: u64,
        path_len: u64,
    },
    MountFat32 {
        blk_endpoint_token: u64,
        blk_pid: u64,
        path_offset: u64,
        path_len: u64,
    },
    VaultUnlock {
        pass_offset: u64,
        pass_len: u64,
        tick: u64,
    },
    VaultLock {
        tick: u64,
    },
    VaultStatus,
    Unmount {
        path_offset: u64,
        path_len: u64,
    },
    Symlink {
        link_offset: u64,
        link_len: u64,
        target_offset: u64,
        target_len: u64,
        tick: u64,
    },
    Readlink {
        path_offset: u64,
        path_len: u64,
        out_offset: u64,
        out_capacity: u64,
    },
    Hardlink {
        existing_offset: u64,
        existing_len: u64,
        new_offset: u64,
        new_len: u64,
        tick: u64,
    },
    Lstat {
        path_offset: u64,
        path_len: u64,
        out_offset: u64,
        out_capacity: u64,
    },
    Trim {
        path_offset: u64,
        path_len: u64,
    },
    BranchCreate {
        scope_offset: u64,
        scope_len: u64,
        tick: u64,
        out_offset: u64,
        out_capacity: u64,
    },
    BranchList {
        out_offset: u64,
        out_capacity: u64,
    },
    BranchInfo {
        branch_id: u64,
        out_offset: u64,
        out_capacity: u64,
    },
    BranchChanges {
        branch_id: u64,
        out_offset: u64,
        out_capacity: u64,
    },
    BranchSeal {
        branch_id: u64,
    },
    BranchUnseal {
        branch_id: u64,
    },
    BranchMerge {
        branch_id: u64,
        expected_generation: u64,
        tick: u64,
        out_offset: u64,
        out_capacity: u64,
    },
    BranchRefresh {
        branch_id: u64,
        tick: u64,
        out_offset: u64,
        out_capacity: u64,
    },
    BranchUndo {
        branch_id: u64,
        tick: u64,
        out_offset: u64,
        out_capacity: u64,
    },
    BranchDrop {
        branch_id: u64,
    },
}

impl RequestPayload {
    /// Returns the wire opcode corresponding to this payload variant.
    pub const fn op(self) -> VfsOp {
        match self {
            Self::AttachVmo { .. } => VfsOp::AttachVmo,
            Self::Open { .. } => VfsOp::Open,
            Self::Read { .. } => VfsOp::Read,
            Self::Write { .. } => VfsOp::Write,
            Self::Seek { .. } => VfsOp::Seek,
            Self::Close { .. } => VfsOp::Close,
            Self::Stat { .. } => VfsOp::Stat,
            Self::ReadDir { .. } => VfsOp::ReadDir,
            Self::Mkdir { .. } => VfsOp::Mkdir,
            Self::Unlink { .. } => VfsOp::Unlink,
            Self::Rmdir { .. } => VfsOp::Rmdir,
            Self::Rename { .. } => VfsOp::Rename,
            Self::Fsync { .. } => VfsOp::Fsync,
            Self::StatFs { .. } => VfsOp::StatFs,
            Self::SnapCreate { .. } => VfsOp::SnapCreate,
            Self::SnapList { .. } => VfsOp::SnapList,
            Self::SnapRollback { .. } => VfsOp::SnapRollback,
            Self::SnapDelete { .. } => VfsOp::SnapDelete,
            Self::SnapDiff { .. } => VfsOp::SnapDiff,
            Self::AddClient { .. } => VfsOp::AddClient,
            Self::SyncPath { .. } => VfsOp::SyncPath,
            Self::MountFat32 { .. } => VfsOp::MountFat32,
            Self::VaultUnlock { .. } => VfsOp::VaultUnlock,
            Self::VaultLock { .. } => VfsOp::VaultLock,
            Self::VaultStatus => VfsOp::VaultStatus,
            Self::Unmount { .. } => VfsOp::Unmount,
            Self::Symlink { .. } => VfsOp::Symlink,
            Self::Readlink { .. } => VfsOp::Readlink,
            Self::Hardlink { .. } => VfsOp::Hardlink,
            Self::Lstat { .. } => VfsOp::Lstat,
            Self::Trim { .. } => VfsOp::Trim,
            Self::BranchCreate { .. } => VfsOp::BranchCreate,
            Self::BranchList { .. } => VfsOp::BranchList,
            Self::BranchInfo { .. } => VfsOp::BranchInfo,
            Self::BranchChanges { .. } => VfsOp::BranchChanges,
            Self::BranchSeal { .. } => VfsOp::BranchSeal,
            Self::BranchUnseal { .. } => VfsOp::BranchUnseal,
            Self::BranchMerge { .. } => VfsOp::BranchMerge,
            Self::BranchRefresh { .. } => VfsOp::BranchRefresh,
            Self::BranchUndo { .. } => VfsOp::BranchUndo,
            Self::BranchDrop { .. } => VfsOp::BranchDrop,
        }
    }
}

impl VfsRequest {
    /// Encodes the request into 8 little-endian `u64` words.
    pub const fn encode_words(self) -> [u64; 8] {
        let op = self.payload.op() as u64;
        let (flags, a0, a1, a2, a3, a4, a5) = match self.payload {
            RequestPayload::AttachVmo {
                vmo_handle,
                vmo_bytes,
            } => (0u32, vmo_handle, vmo_bytes, 0, 0, 0, 0),
            RequestPayload::Open {
                path_offset,
                path_len,
                flags,
            } => (flags.bits(), path_offset, path_len, 0, 0, 0, 0),
            RequestPayload::Read {
                fd,
                vmo_offset,
                len,
            } => (0, fd.raw() as u64, vmo_offset, len, 0, 0, 0),
            RequestPayload::Write {
                fd,
                vmo_offset,
                len,
                tick,
            } => (0, fd.raw() as u64, vmo_offset, len, tick, 0, 0),
            RequestPayload::Seek { fd, pos } => {
                let (whence, raw_off) = match pos {
                    SeekFrom::Start(off) => (SEEK_WHENCE_START, off),
                    SeekFrom::Current(off) => (SEEK_WHENCE_CURRENT, off as u64),
                    SeekFrom::End(off) => (SEEK_WHENCE_END, off as u64),
                };
                (whence, fd.raw() as u64, raw_off, 0, 0, 0, 0)
            }
            RequestPayload::Close { fd } => (0, fd.raw() as u64, 0, 0, 0, 0, 0),
            RequestPayload::Stat {
                path_offset,
                path_len,
                out_offset,
                out_capacity,
            }
            | RequestPayload::ReadDir {
                path_offset,
                path_len,
                out_offset,
                out_capacity,
            }
            | RequestPayload::StatFs {
                path_offset,
                path_len,
                out_offset,
                out_capacity,
            }
            | RequestPayload::SnapList {
                path_offset,
                path_len,
                out_offset,
                out_capacity,
            } => (0, path_offset, path_len, out_offset, out_capacity, 0, 0),
            RequestPayload::Mkdir {
                path_offset,
                path_len,
                tick,
            }
            | RequestPayload::Unlink {
                path_offset,
                path_len,
                tick,
            }
            | RequestPayload::Rmdir {
                path_offset,
                path_len,
                tick,
            } => (0, path_offset, path_len, tick, 0, 0, 0),
            RequestPayload::Rename {
                old_offset,
                old_len,
                new_offset,
                new_len,
                tick,
            } => (0, old_offset, old_len, new_offset, new_len, tick, 0),
            RequestPayload::Fsync { fd } => (0, fd.raw() as u64, 0, 0, 0, 0, 0),
            RequestPayload::SnapCreate {
                path_offset,
                path_len,
                name_offset,
                name_len,
                tick,
            }
            | RequestPayload::SnapRollback {
                path_offset,
                path_len,
                name_offset,
                name_len,
                tick,
            } => (0, path_offset, path_len, name_offset, name_len, tick, 0),
            RequestPayload::SnapDelete {
                path_offset,
                path_len,
                name_offset,
                name_len,
            } => (0, path_offset, path_len, name_offset, name_len, 0, 0),
            RequestPayload::SnapDiff {
                path,
                from,
                to,
                out_offset,
                out_capacity,
            } => {
                let mut f = 0u32;
                let from_word = match from {
                    Some(s) => {
                        f |= SNAP_DIFF_FLAG_HAS_FROM;
                        s.pack()
                    }
                    None => 0,
                };
                let to_word = match to {
                    Some(s) => {
                        f |= SNAP_DIFF_FLAG_HAS_TO;
                        s.pack()
                    }
                    None => 0,
                };
                (
                    f,
                    path.pack(),
                    from_word,
                    to_word,
                    out_offset,
                    out_capacity,
                    0,
                )
            }
            RequestPayload::AddClient {
                endpoint_token,
                client_pid,
                rights,
                prefix_offset,
                prefix_len,
            } => {
                let prefix = VmoSlice32 {
                    offset: prefix_offset as u32,
                    len: prefix_len as u32,
                };
                (0, endpoint_token, client_pid, rights, prefix.pack(), 0, 0)
            }
            RequestPayload::SyncPath {
                path_offset,
                path_len,
            } => (0, path_offset, path_len, 0, 0, 0, 0),
            RequestPayload::MountFat32 {
                blk_endpoint_token,
                blk_pid,
                path_offset,
                path_len,
            } => (0, blk_endpoint_token, blk_pid, path_offset, path_len, 0, 0),
            RequestPayload::VaultUnlock {
                pass_offset,
                pass_len,
                tick,
            } => (0, pass_offset, pass_len, tick, 0, 0, 0),
            RequestPayload::VaultLock { tick } => (0, tick, 0, 0, 0, 0, 0),
            RequestPayload::VaultStatus => (0, 0, 0, 0, 0, 0, 0),
            RequestPayload::Unmount {
                path_offset,
                path_len,
            }
            | RequestPayload::Trim {
                path_offset,
                path_len,
            } => (0, path_offset, path_len, 0, 0, 0, 0),
            RequestPayload::Symlink {
                link_offset,
                link_len,
                target_offset,
                target_len,
                tick,
            } => (0, link_offset, link_len, target_offset, target_len, tick, 0),
            RequestPayload::Hardlink {
                existing_offset,
                existing_len,
                new_offset,
                new_len,
                tick,
            } => (
                0,
                existing_offset,
                existing_len,
                new_offset,
                new_len,
                tick,
                0,
            ),
            RequestPayload::Readlink {
                path_offset,
                path_len,
                out_offset,
                out_capacity,
            }
            | RequestPayload::Lstat {
                path_offset,
                path_len,
                out_offset,
                out_capacity,
            } => (0, path_offset, path_len, out_offset, out_capacity, 0, 0),
            RequestPayload::BranchCreate { .. }
            | RequestPayload::BranchList { .. }
            | RequestPayload::BranchInfo { .. }
            | RequestPayload::BranchChanges { .. }
            | RequestPayload::BranchSeal { .. }
            | RequestPayload::BranchUnseal { .. }
            | RequestPayload::BranchMerge { .. }
            | RequestPayload::BranchRefresh { .. }
            | RequestPayload::BranchUndo { .. }
            | RequestPayload::BranchDrop { .. } => {
                crate::wire_branch::encode_branch_args(self.payload)
            }
        };
        let header = (VFS_WIRE_VERSION as u64) | (op << 16) | ((flags as u64) << 32);
        [header, self.request_id, a0, a1, a2, a3, a4, a5]
    }

    /// Encodes the request into a 64-byte little-endian IPC control frame.
    pub fn encode(self) -> [u8; VFS_FRAME_BYTES] {
        words_to_bytes(self.encode_words())
    }

    /// Decodes a request from 8 `u64` words with strict version, flag, and padding checks.
    pub fn decode_words(words: [u64; 8]) -> Result<Self, WireError> {
        let version = (words[0] & 0xFFFF) as u16;
        if version != VFS_WIRE_VERSION {
            return Err(WireError::BadVersion);
        }
        let op_raw = ((words[0] >> 16) & 0xFFFF) as u16;
        let op = VfsOp::from_u16(op_raw).ok_or(WireError::InvalidOp)?;
        let flags = (words[0] >> 32) as u32;
        let request_id = words[1];

        let (payload, used_args, allow_flags) = match op {
            VfsOp::AttachVmo => {
                if words[2] == 0 || words[3] == 0 {
                    return Err(WireError::InvalidValue);
                }
                (
                    RequestPayload::AttachVmo {
                        vmo_handle: words[2],
                        vmo_bytes: words[3],
                    },
                    2,
                    false,
                )
            }
            VfsOp::Open => {
                let open_flags = OpenFlags::from_bits(flags).ok_or(WireError::InvalidFlags)?;
                (
                    RequestPayload::Open {
                        path_offset: words[2],
                        path_len: words[3],
                        flags: open_flags,
                    },
                    2,
                    true,
                )
            }
            VfsOp::Read => (
                RequestPayload::Read {
                    fd: decode_fd(words[2])?,
                    vmo_offset: words[3],
                    len: words[4],
                },
                3,
                false,
            ),
            VfsOp::Write => (
                RequestPayload::Write {
                    fd: decode_fd(words[2])?,
                    vmo_offset: words[3],
                    len: words[4],
                    tick: words[5],
                },
                4,
                false,
            ),
            VfsOp::Seek => {
                let pos = match flags {
                    SEEK_WHENCE_START => SeekFrom::Start(words[3]),
                    SEEK_WHENCE_CURRENT => SeekFrom::Current(words[3] as i64),
                    SEEK_WHENCE_END => SeekFrom::End(words[3] as i64),
                    _ => return Err(WireError::InvalidFlags),
                };
                (
                    RequestPayload::Seek {
                        fd: decode_fd(words[2])?,
                        pos,
                    },
                    2,
                    true,
                )
            }
            VfsOp::Close => (
                RequestPayload::Close {
                    fd: decode_fd(words[2])?,
                },
                1,
                false,
            ),
            VfsOp::Stat => (
                RequestPayload::Stat {
                    path_offset: words[2],
                    path_len: words[3],
                    out_offset: words[4],
                    out_capacity: words[5],
                },
                4,
                false,
            ),
            VfsOp::ReadDir => (
                RequestPayload::ReadDir {
                    path_offset: words[2],
                    path_len: words[3],
                    out_offset: words[4],
                    out_capacity: words[5],
                },
                4,
                false,
            ),
            VfsOp::Mkdir => (
                RequestPayload::Mkdir {
                    path_offset: words[2],
                    path_len: words[3],
                    tick: words[4],
                },
                3,
                false,
            ),
            VfsOp::Unlink => (
                RequestPayload::Unlink {
                    path_offset: words[2],
                    path_len: words[3],
                    tick: words[4],
                },
                3,
                false,
            ),
            VfsOp::Rmdir => (
                RequestPayload::Rmdir {
                    path_offset: words[2],
                    path_len: words[3],
                    tick: words[4],
                },
                3,
                false,
            ),
            VfsOp::Rename => (
                RequestPayload::Rename {
                    old_offset: words[2],
                    old_len: words[3],
                    new_offset: words[4],
                    new_len: words[5],
                    tick: words[6],
                },
                5,
                false,
            ),
            VfsOp::Fsync => (
                RequestPayload::Fsync {
                    fd: decode_fd(words[2])?,
                },
                1,
                false,
            ),
            VfsOp::StatFs => (
                RequestPayload::StatFs {
                    path_offset: words[2],
                    path_len: words[3],
                    out_offset: words[4],
                    out_capacity: words[5],
                },
                4,
                false,
            ),
            VfsOp::SnapCreate => (
                RequestPayload::SnapCreate {
                    path_offset: words[2],
                    path_len: words[3],
                    name_offset: words[4],
                    name_len: words[5],
                    tick: words[6],
                },
                5,
                false,
            ),
            VfsOp::SnapList => (
                RequestPayload::SnapList {
                    path_offset: words[2],
                    path_len: words[3],
                    out_offset: words[4],
                    out_capacity: words[5],
                },
                4,
                false,
            ),
            VfsOp::SnapRollback => (
                RequestPayload::SnapRollback {
                    path_offset: words[2],
                    path_len: words[3],
                    name_offset: words[4],
                    name_len: words[5],
                    tick: words[6],
                },
                5,
                false,
            ),
            VfsOp::SnapDelete => (
                RequestPayload::SnapDelete {
                    path_offset: words[2],
                    path_len: words[3],
                    name_offset: words[4],
                    name_len: words[5],
                },
                4,
                false,
            ),
            VfsOp::SnapDiff => {
                if flags & !SNAP_DIFF_FLAGS_MASK != 0 {
                    return Err(WireError::InvalidFlags);
                }
                let from = if flags & SNAP_DIFF_FLAG_HAS_FROM != 0 {
                    Some(VmoSlice32::unpack(words[3]))
                } else {
                    if words[3] != 0 {
                        return Err(WireError::NonZeroPadding);
                    }
                    None
                };
                let to = if flags & SNAP_DIFF_FLAG_HAS_TO != 0 {
                    Some(VmoSlice32::unpack(words[4]))
                } else {
                    if words[4] != 0 {
                        return Err(WireError::NonZeroPadding);
                    }
                    None
                };
                (
                    RequestPayload::SnapDiff {
                        path: VmoSlice32::unpack(words[2]),
                        from,
                        to,
                        out_offset: words[5],
                        out_capacity: words[6],
                    },
                    5,
                    true,
                )
            }
            VfsOp::AddClient => {
                let endpoint_token = words[2];
                let client_pid = words[3];
                let rights = words[4];
                let prefix = VmoSlice32::unpack(words[5]);
                let rights_ok = u32::try_from(rights)
                    .ok()
                    .and_then(VfsRights::from_bits)
                    .is_some();
                if endpoint_token == 0 || client_pid == 0 || !rights_ok || prefix.len == 0 {
                    return Err(WireError::InvalidValue);
                }
                (
                    RequestPayload::AddClient {
                        endpoint_token,
                        client_pid,
                        rights,
                        prefix_offset: u64::from(prefix.offset),
                        prefix_len: u64::from(prefix.len),
                    },
                    4,
                    false,
                )
            }
            VfsOp::SyncPath => (
                RequestPayload::SyncPath {
                    path_offset: words[2],
                    path_len: words[3],
                },
                2,
                false,
            ),
            VfsOp::MountFat32 => {
                if words[2] == 0 || words[5] == 0 {
                    return Err(WireError::InvalidValue);
                }
                (
                    RequestPayload::MountFat32 {
                        blk_endpoint_token: words[2],
                        blk_pid: words[3],
                        path_offset: words[4],
                        path_len: words[5],
                    },
                    4,
                    false,
                )
            }
            VfsOp::VaultUnlock => {
                if words[3] == 0 {
                    return Err(WireError::InvalidValue);
                }
                (
                    RequestPayload::VaultUnlock {
                        pass_offset: words[2],
                        pass_len: words[3],
                        tick: words[4],
                    },
                    3,
                    false,
                )
            }
            VfsOp::VaultLock => (RequestPayload::VaultLock { tick: words[2] }, 1, false),
            VfsOp::VaultStatus => (RequestPayload::VaultStatus, 0, false),
            VfsOp::Unmount => {
                if words[3] == 0 {
                    return Err(WireError::InvalidValue);
                }
                (
                    RequestPayload::Unmount {
                        path_offset: words[2],
                        path_len: words[3],
                    },
                    2,
                    false,
                )
            }
            VfsOp::Symlink => (
                RequestPayload::Symlink {
                    link_offset: words[2],
                    link_len: words[3],
                    target_offset: words[4],
                    target_len: words[5],
                    tick: words[6],
                },
                5,
                false,
            ),
            VfsOp::Readlink => (
                RequestPayload::Readlink {
                    path_offset: words[2],
                    path_len: words[3],
                    out_offset: words[4],
                    out_capacity: words[5],
                },
                4,
                false,
            ),
            VfsOp::Hardlink => (
                RequestPayload::Hardlink {
                    existing_offset: words[2],
                    existing_len: words[3],
                    new_offset: words[4],
                    new_len: words[5],
                    tick: words[6],
                },
                5,
                false,
            ),
            VfsOp::Lstat => (
                RequestPayload::Lstat {
                    path_offset: words[2],
                    path_len: words[3],
                    out_offset: words[4],
                    out_capacity: words[5],
                },
                4,
                false,
            ),
            VfsOp::Trim => (
                RequestPayload::Trim {
                    path_offset: words[2],
                    path_len: words[3],
                },
                2,
                false,
            ),
            VfsOp::BranchCreate
            | VfsOp::BranchList
            | VfsOp::BranchInfo
            | VfsOp::BranchChanges
            | VfsOp::BranchSeal
            | VfsOp::BranchUnseal
            | VfsOp::BranchMerge
            | VfsOp::BranchRefresh
            | VfsOp::BranchUndo
            | VfsOp::BranchDrop => crate::wire_branch::decode_branch_args(op, words)?,
        };

        if !allow_flags && flags != 0 {
            return Err(WireError::InvalidFlags);
        }
        if words[2 + used_args..].iter().any(|&w| w != 0) {
            return Err(WireError::NonZeroPadding);
        }

        Ok(Self {
            request_id,
            payload,
        })
    }

    /// Decodes a request from a 64-byte little-endian IPC control frame.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let words = bytes_to_words(bytes)?;
        Self::decode_words(words)
    }
}

/// Decoded 64-byte VFS IPC reply control frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VfsReply {
    pub request_id: u64,
    pub status: Result<(), VfsError>,
    pub value0: u64,
    pub value1: u64,
}

impl VfsReply {
    /// Constructs a successful reply frame.
    pub const fn ok(request_id: u64, value0: u64, value1: u64) -> Self {
        Self {
            request_id,
            status: Ok(()),
            value0,
            value1,
        }
    }

    /// Constructs an error reply frame.
    pub const fn err(request_id: u64, error: VfsError) -> Self {
        Self {
            request_id,
            status: Err(error),
            value0: 0,
            value1: 0,
        }
    }

    /// Encodes the reply into 8 little-endian `u64` words.
    pub const fn encode_words(self) -> [u64; 8] {
        let status_code = match self.status {
            Ok(()) => 0u32,
            Err(e) => e.code(),
        };
        let header = (VFS_WIRE_VERSION as u64) | ((status_code as u64) << 32);
        [
            header,
            self.request_id,
            self.value0,
            self.value1,
            0,
            0,
            0,
            0,
        ]
    }

    /// Encodes the reply into a 64-byte little-endian IPC control frame.
    pub fn encode(self) -> [u8; VFS_FRAME_BYTES] {
        words_to_bytes(self.encode_words())
    }

    /// Decodes a reply from 8 `u64` words.
    pub fn decode_words(words: [u64; 8]) -> Result<Self, WireError> {
        let version = (words[0] & 0xFFFF) as u16;
        if version != VFS_WIRE_VERSION {
            return Err(WireError::BadVersion);
        }
        let reserved = ((words[0] >> 16) & 0xFFFF) as u16;
        if reserved != 0 || words[4..].iter().any(|&w| w != 0) {
            return Err(WireError::NonZeroPadding);
        }
        let status_code = (words[0] >> 32) as u32;
        let status = if status_code == 0 {
            Ok(())
        } else {
            Err(VfsError::from_code(status_code).ok_or(WireError::InvalidStatus)?)
        };
        Ok(Self {
            request_id: words[1],
            status,
            value0: words[2],
            value1: words[3],
        })
    }

    /// Decodes a reply from a 64-byte little-endian IPC control frame.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let words = bytes_to_words(bytes)?;
        Self::decode_words(words)
    }
}

/// Encodes [`Stat`] into a fixed 64-byte little-endian representation for shared VMO transfer.
pub fn encode_stat(stat: &Stat) -> [u8; STAT_ENCODED_LEN] {
    let mut out = [0u8; STAT_ENCODED_LEN];
    out[0..8].copy_from_slice(&stat.ino.to_le_bytes());
    out[8] = stat.kind as u8;
    out[12..16].copy_from_slice(&stat.mode.to_le_bytes());
    out[16..24].copy_from_slice(&stat.size.to_le_bytes());
    out[24..32].copy_from_slice(&stat.blocks.to_le_bytes());
    out[32..36].copy_from_slice(&stat.links.to_le_bytes());
    out[40..48].copy_from_slice(&stat.generation.to_le_bytes());
    out[48..56].copy_from_slice(&stat.created_tick.to_le_bytes());
    out[56..64].copy_from_slice(&stat.modified_tick.to_le_bytes());
    out
}

/// Decodes a fixed 64-byte little-endian [`Stat`] payload from a shared VMO buffer.
pub fn decode_stat(bytes: &[u8]) -> Result<Stat, WireError> {
    if bytes.len() < STAT_ENCODED_LEN {
        return Err(WireError::Truncated);
    }
    if bytes.len() > STAT_ENCODED_LEN {
        return Err(WireError::TrailingBytes);
    }
    if bytes[9..12] != [0, 0, 0] || bytes[36..40] != [0, 0, 0, 0] {
        return Err(WireError::NonZeroPadding);
    }
    let kind = decode_file_kind(bytes[8])?;
    Ok(Stat {
        ino: read_u64(bytes, 0),
        kind,
        mode: read_u32(bytes, 12),
        size: read_u64(bytes, 16),
        blocks: read_u64(bytes, 24),
        links: read_u32(bytes, 32),
        generation: read_u64(bytes, 40),
        created_tick: read_u64(bytes, 48),
        modified_tick: read_u64(bytes, 56),
    })
}

/// Encodes [`FsStats`] into a fixed 40-byte little-endian representation.
pub fn encode_fs_stats(stats: &FsStats) -> [u8; FS_STATS_ENCODED_LEN] {
    let mut out = [0u8; FS_STATS_ENCODED_LEN];
    out[0..4].copy_from_slice(&stats.block_size.to_le_bytes());
    out[4..8].copy_from_slice(&stats.snapshot_count.to_le_bytes());
    out[8..16].copy_from_slice(&stats.total_blocks.to_le_bytes());
    out[16..24].copy_from_slice(&stats.used_blocks.to_le_bytes());
    out[24..32].copy_from_slice(&stats.free_blocks.to_le_bytes());
    out[32..40].copy_from_slice(&stats.generation.to_le_bytes());
    out
}

/// Decodes a fixed 40-byte little-endian [`FsStats`] payload.
pub fn decode_fs_stats(bytes: &[u8]) -> Result<FsStats, WireError> {
    if bytes.len() < FS_STATS_ENCODED_LEN {
        return Err(WireError::Truncated);
    }
    if bytes.len() > FS_STATS_ENCODED_LEN {
        return Err(WireError::TrailingBytes);
    }
    Ok(FsStats {
        block_size: read_u32(bytes, 0),
        snapshot_count: read_u32(bytes, 4),
        total_blocks: read_u64(bytes, 8),
        used_blocks: read_u64(bytes, 16),
        free_blocks: read_u64(bytes, 24),
        generation: read_u64(bytes, 32),
    })
}

/// Encodes a list of [`DirEntry`] records in little-endian format for shared VMO transfer.
pub fn encode_dir_entries(entries: &[DirEntry]) -> Result<Vec<u8>, WireError> {
    let count = u32::try_from(entries.len()).map_err(|_| WireError::TooLarge)?;
    let mut out = Vec::with_capacity(4 + entries.len() * DIR_ENTRY_MIN_LEN);
    out.extend_from_slice(&count.to_le_bytes());
    for entry in entries {
        let name_bytes = entry.name.as_bytes();
        let name_len = u16::try_from(name_bytes.len()).map_err(|_| WireError::TooLarge)?;
        out.extend_from_slice(&entry.ino.to_le_bytes());
        out.extend_from_slice(&entry.size.to_le_bytes());
        out.push(entry.kind as u8);
        out.push(0);
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(name_bytes);
    }
    Ok(out)
}

/// Decodes a little-endian [`DirEntry`] list from a shared VMO buffer.
pub fn decode_dir_entries(bytes: &[u8]) -> Result<Vec<DirEntry>, WireError> {
    if bytes.len() < 4 {
        return Err(WireError::Truncated);
    }
    let count = read_u32(bytes, 0) as usize;
    let remaining = bytes.len() - 4;
    if count > remaining / DIR_ENTRY_MIN_LEN {
        return Err(WireError::Truncated);
    }
    let mut entries = Vec::with_capacity(count);
    let mut pos = 4usize;
    for _ in 0..count {
        if bytes.len() - pos < DIR_ENTRY_MIN_LEN {
            return Err(WireError::Truncated);
        }
        let ino = read_u64(bytes, pos);
        let size = read_u64(bytes, pos + 8);
        let kind = decode_file_kind(bytes[pos + 16])?;
        if bytes[pos + 17] != 0 {
            return Err(WireError::NonZeroPadding);
        }
        let name_len = usize::from(read_u16(bytes, pos + 18));
        pos += DIR_ENTRY_MIN_LEN;
        if bytes.len() - pos < name_len {
            return Err(WireError::Truncated);
        }
        let name = core::str::from_utf8(&bytes[pos..pos + name_len])
            .map_err(|_| WireError::InvalidUtf8)?;
        pos += name_len;
        entries.push(DirEntry {
            name: String::from(name),
            ino,
            kind,
            size,
        });
    }
    if pos != bytes.len() {
        return Err(WireError::TrailingBytes);
    }
    Ok(entries)
}

/// Encodes a list of [`SnapshotInfo`] records in little-endian format for shared VMO transfer.
pub fn encode_snapshot_list(snapshots: &[SnapshotInfo]) -> Result<Vec<u8>, WireError> {
    let count = u32::try_from(snapshots.len()).map_err(|_| WireError::TooLarge)?;
    let mut out = Vec::with_capacity(4 + snapshots.len() * SNAP_INFO_MIN_LEN);
    out.extend_from_slice(&count.to_le_bytes());
    for snap in snapshots {
        let name_bytes = snap.name.as_bytes();
        let name_len = u16::try_from(name_bytes.len()).map_err(|_| WireError::TooLarge)?;
        out.extend_from_slice(&snap.id.to_le_bytes());
        out.extend_from_slice(&snap.root_tree_block.to_le_bytes());
        out.extend_from_slice(&snap.generation.to_le_bytes());
        out.extend_from_slice(&snap.created_tick.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&[0u8; 2]);
        out.extend_from_slice(name_bytes);
    }
    Ok(out)
}

/// Decodes a little-endian [`SnapshotInfo`] list from a shared VMO buffer.
pub fn decode_snapshot_list(bytes: &[u8]) -> Result<Vec<SnapshotInfo>, WireError> {
    if bytes.len() < 4 {
        return Err(WireError::Truncated);
    }
    let count = read_u32(bytes, 0) as usize;
    let remaining = bytes.len() - 4;
    if count > remaining / SNAP_INFO_MIN_LEN {
        return Err(WireError::Truncated);
    }
    let mut snapshots = Vec::with_capacity(count);
    let mut pos = 4usize;
    for _ in 0..count {
        if bytes.len() - pos < SNAP_INFO_MIN_LEN {
            return Err(WireError::Truncated);
        }
        let id = read_u64(bytes, pos);
        let root_tree_block = read_u64(bytes, pos + 8);
        let generation = read_u64(bytes, pos + 16);
        let created_tick = read_u64(bytes, pos + 24);
        let name_len = usize::from(read_u16(bytes, pos + 32));
        if bytes[pos + 34..pos + 36] != [0, 0] {
            return Err(WireError::NonZeroPadding);
        }
        pos += SNAP_INFO_MIN_LEN;
        if bytes.len() - pos < name_len {
            return Err(WireError::Truncated);
        }
        let name = core::str::from_utf8(&bytes[pos..pos + name_len])
            .map_err(|_| WireError::InvalidUtf8)?;
        pos += name_len;
        snapshots.push(SnapshotInfo {
            id,
            name: String::from(name),
            root_tree_block,
            generation,
            created_tick,
        });
    }
    if pos != bytes.len() {
        return Err(WireError::TrailingBytes);
    }
    Ok(snapshots)
}

/// Encodes a list of [`DiffEntry`] records in little-endian format for shared VMO transfer.
pub fn encode_diff_entries(entries: &[DiffEntry]) -> Result<Vec<u8>, WireError> {
    let count = u32::try_from(entries.len()).map_err(|_| WireError::TooLarge)?;
    let mut out = Vec::with_capacity(4 + entries.len() * DIFF_ENTRY_MIN_LEN);
    out.extend_from_slice(&count.to_le_bytes());
    for entry in entries {
        let path_bytes = entry.path.as_bytes();
        let path_len = u16::try_from(path_bytes.len()).map_err(|_| WireError::TooLarge)?;
        out.extend_from_slice(&entry.ino.to_le_bytes());
        out.push(entry.kind as u8);
        out.push(entry.file_kind as u8);
        out.extend_from_slice(&path_len.to_le_bytes());
        out.extend_from_slice(path_bytes);
    }
    Ok(out)
}

/// Decodes a little-endian [`DiffEntry`] list from a shared VMO buffer.
pub fn decode_diff_entries(bytes: &[u8]) -> Result<Vec<DiffEntry>, WireError> {
    if bytes.len() < 4 {
        return Err(WireError::Truncated);
    }
    let count = read_u32(bytes, 0) as usize;
    let remaining = bytes.len() - 4;
    if count > remaining / DIFF_ENTRY_MIN_LEN {
        return Err(WireError::Truncated);
    }
    let mut entries = Vec::with_capacity(count);
    let mut pos = 4usize;
    for _ in 0..count {
        if bytes.len() - pos < DIFF_ENTRY_MIN_LEN {
            return Err(WireError::Truncated);
        }
        let ino = read_u64(bytes, pos);
        let kind = decode_diff_kind(bytes[pos + 8])?;
        let file_kind = decode_file_kind(bytes[pos + 9])?;
        let path_len = usize::from(read_u16(bytes, pos + 10));
        pos += DIFF_ENTRY_MIN_LEN;
        if bytes.len() - pos < path_len {
            return Err(WireError::Truncated);
        }
        let path = core::str::from_utf8(&bytes[pos..pos + path_len])
            .map_err(|_| WireError::InvalidUtf8)?;
        pos += path_len;
        entries.push(DiffEntry {
            path: String::from(path),
            ino,
            kind,
            file_kind,
        });
    }
    if pos != bytes.len() {
        return Err(WireError::TrailingBytes);
    }
    Ok(entries)
}

fn decode_fd(word: u64) -> Result<Fd, WireError> {
    let raw = u32::try_from(word).map_err(|_| WireError::InvalidValue)?;
    if raw == 0 {
        return Err(WireError::InvalidValue);
    }
    Ok(Fd(raw))
}

pub(crate) const fn decode_file_kind(raw: u8) -> Result<FileKind, WireError> {
    match raw {
        1 => Ok(FileKind::File),
        2 => Ok(FileKind::Directory),
        3 => Ok(FileKind::Symlink),
        _ => Err(WireError::InvalidValue),
    }
}

const fn decode_diff_kind(raw: u8) -> Result<DiffKind, WireError> {
    match raw {
        1 => Ok(DiffKind::Added),
        2 => Ok(DiffKind::Removed),
        3 => Ok(DiffKind::Modified),
        _ => Err(WireError::InvalidValue),
    }
}

fn words_to_bytes(words: [u64; 8]) -> [u8; VFS_FRAME_BYTES] {
    let mut out = [0u8; VFS_FRAME_BYTES];
    for (idx, word) in words.iter().enumerate() {
        let start = idx * 8;
        out[start..start + 8].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn bytes_to_words(bytes: &[u8]) -> Result<[u64; 8], WireError> {
    let exact: &[u8; VFS_FRAME_BYTES] = bytes.try_into().map_err(|_| WireError::FrameSize)?;
    let mut words = [0u64; 8];
    for (idx, dst) in words.iter_mut().enumerate() {
        let start = idx * 8;
        *dst = read_u64(exact, start);
    }
    Ok(words)
}

pub(crate) fn read_u16(bytes: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([bytes[off], bytes[off + 1]])
}

pub(crate) fn read_u32(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

pub(crate) fn read_u64(bytes: &[u8], off: usize) -> u64 {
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
