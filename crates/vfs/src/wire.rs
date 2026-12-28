// SPDX-License-Identifier: Apache-2.0
//! Versioned 64-byte (`[u64; 8]`) VFS IPC control-frame types and shared-VMO payload re-exports.

use core::fmt;

use crate::error::VfsError;
use crate::mount::{Fd, OpenFlags, SeekFrom};

pub use crate::wire_codec::{
    decode_diff_entries, decode_dir_entries, decode_fs_stats, decode_snapshot_list, decode_stat,
    encode_diff_entries, encode_dir_entries, encode_fs_stats, encode_snapshot_list, encode_stat,
};
pub(crate) use crate::wire_codec::{decode_file_kind, read_u16, read_u32, read_u64};

/// Current binary VFS IPC wire protocol version.
pub const VFS_WIRE_VERSION: u16 = 1;
/// Size of one RusticOS IPC control frame in bytes (`[u64; 8]`).
pub const VFS_FRAME_BYTES: usize = 64;
/// Fixed encoded byte length of [`rustic_rusticfs::Stat`] in a shared VMO buffer.
pub const STAT_ENCODED_LEN: usize = 64;
/// Fixed encoded byte length of [`rustic_rusticfs::FsStats`] in a shared VMO buffer.
pub const FS_STATS_ENCODED_LEN: usize = 40;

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
}
