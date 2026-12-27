// SPDX-License-Identifier: Apache-2.0
//! Wire protocol codecs for VFS CoW folder branch operations (`BranchCreate`..`BranchDrop`).

use alloc::string::String;
use alloc::vec::Vec;

use rustic_rusticfs::{
    BranchInfo, BranchState, BranchUsage, Change, ChangeKind, Conflict, ConflictReason,
    MergeOutcome, Version,
};

use crate::wire::{
    RequestPayload, VfsOp, WireError, decode_file_kind, read_u16, read_u32, read_u64,
};

/// Reply `value1` discriminant when [`MergeOutcome::Applied`] is encoded into the VMO.
pub const MERGE_OUTCOME_APPLIED: u64 = 1;
/// Reply `value1` discriminant when [`MergeOutcome::Conflicts`] is encoded into the VMO.
pub const MERGE_OUTCOME_CONFLICTS: u64 = 2;
/// Reply `value1` discriminant when [`MergeOutcome::HeadMoved`] is encoded into the VMO.
pub const MERGE_OUTCOME_HEAD_MOVED: u64 = 3;

const BRANCH_INFO_MIN_LEN: usize = 28;
const BRANCH_STATUS_HEADER_LEN: usize = 16;
const CHANGE_MIN_LEN: usize = 8;
const VERSION_ENCODED_LEN: usize = 24;
const MERGE_OUTCOME_HEADER_LEN: usize = 16;
const CONFLICT_MIN_LEN: usize = 4;

const CHANGE_FLAG_OLD_PATH: u8 = 1 << 0;
const CHANGE_FLAG_OLD_VER: u8 = 1 << 1;
const CHANGE_FLAG_NEW_VER: u8 = 1 << 2;
const CHANGE_FLAGS_MASK: u8 = CHANGE_FLAG_OLD_PATH | CHANGE_FLAG_OLD_VER | CHANGE_FLAG_NEW_VER;

/// Combined branch metadata and CoW block usage returned by `BranchInfo`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchStatus {
    pub info: BranchInfo,
    pub usage: BranchUsage,
}

/// Encodes branch request payload arguments for [`crate::wire::VfsRequest::encode_words`].
pub(crate) const fn encode_branch_args(
    payload: RequestPayload,
) -> (u32, u64, u64, u64, u64, u64, u64) {
    match payload {
        RequestPayload::BranchCreate {
            scope_offset,
            scope_len,
            tick,
            out_offset,
            out_capacity,
        } => (
            0,
            scope_offset,
            scope_len,
            tick,
            out_offset,
            out_capacity,
            0,
        ),
        RequestPayload::BranchList {
            out_offset,
            out_capacity,
        } => (0, out_offset, out_capacity, 0, 0, 0, 0),
        RequestPayload::BranchInfo {
            branch_id,
            out_offset,
            out_capacity,
        }
        | RequestPayload::BranchChanges {
            branch_id,
            out_offset,
            out_capacity,
        } => (0, branch_id, out_offset, out_capacity, 0, 0, 0),
        RequestPayload::BranchSeal { branch_id }
        | RequestPayload::BranchUnseal { branch_id }
        | RequestPayload::BranchDrop { branch_id } => (0, branch_id, 0, 0, 0, 0, 0),
        RequestPayload::BranchMerge {
            branch_id,
            expected_generation,
            tick,
            out_offset,
            out_capacity,
        } => (
            0,
            branch_id,
            expected_generation,
            tick,
            out_offset,
            out_capacity,
            0,
        ),
        RequestPayload::BranchRefresh {
            branch_id,
            tick,
            out_offset,
            out_capacity,
        }
        | RequestPayload::BranchUndo {
            branch_id,
            tick,
            out_offset,
            out_capacity,
        } => (0, branch_id, tick, out_offset, out_capacity, 0, 0),
        _ => (0, 0, 0, 0, 0, 0, 0),
    }
}

/// Decodes branch request payload arguments for [`crate::wire::VfsRequest::decode_words`].
pub(crate) fn decode_branch_args(
    op: VfsOp,
    words: [u64; 8],
) -> Result<(RequestPayload, usize, bool), WireError> {
    match op {
        VfsOp::BranchCreate => {
            if words[3] == 0 {
                return Err(WireError::InvalidValue);
            }
            Ok((
                RequestPayload::BranchCreate {
                    scope_offset: words[2],
                    scope_len: words[3],
                    tick: words[4],
                    out_offset: words[5],
                    out_capacity: words[6],
                },
                5,
                false,
            ))
        }
        VfsOp::BranchList => Ok((
            RequestPayload::BranchList {
                out_offset: words[2],
                out_capacity: words[3],
            },
            2,
            false,
        )),
        VfsOp::BranchInfo => {
            if words[2] == 0 {
                return Err(WireError::InvalidValue);
            }
            Ok((
                RequestPayload::BranchInfo {
                    branch_id: words[2],
                    out_offset: words[3],
                    out_capacity: words[4],
                },
                3,
                false,
            ))
        }
        VfsOp::BranchChanges => {
            if words[2] == 0 {
                return Err(WireError::InvalidValue);
            }
            Ok((
                RequestPayload::BranchChanges {
                    branch_id: words[2],
                    out_offset: words[3],
                    out_capacity: words[4],
                },
                3,
                false,
            ))
        }
        VfsOp::BranchSeal => {
            if words[2] == 0 {
                return Err(WireError::InvalidValue);
            }
            Ok((
                RequestPayload::BranchSeal {
                    branch_id: words[2],
                },
                1,
                false,
            ))
        }
        VfsOp::BranchUnseal => {
            if words[2] == 0 {
                return Err(WireError::InvalidValue);
            }
            Ok((
                RequestPayload::BranchUnseal {
                    branch_id: words[2],
                },
                1,
                false,
            ))
        }
        VfsOp::BranchMerge => {
            if words[2] == 0 {
                return Err(WireError::InvalidValue);
            }
            Ok((
                RequestPayload::BranchMerge {
                    branch_id: words[2],
                    expected_generation: words[3],
                    tick: words[4],
                    out_offset: words[5],
                    out_capacity: words[6],
                },
                5,
                false,
            ))
        }
        VfsOp::BranchRefresh => {
            if words[2] == 0 {
                return Err(WireError::InvalidValue);
            }
            Ok((
                RequestPayload::BranchRefresh {
                    branch_id: words[2],
                    tick: words[3],
                    out_offset: words[4],
                    out_capacity: words[5],
                },
                4,
                false,
            ))
        }
        VfsOp::BranchUndo => {
            if words[2] == 0 {
                return Err(WireError::InvalidValue);
            }
            Ok((
                RequestPayload::BranchUndo {
                    branch_id: words[2],
                    tick: words[3],
                    out_offset: words[4],
                    out_capacity: words[5],
                },
                4,
                false,
            ))
        }
        VfsOp::BranchDrop => {
            if words[2] == 0 {
                return Err(WireError::InvalidValue);
            }
            Ok((
                RequestPayload::BranchDrop {
                    branch_id: words[2],
                },
                1,
                false,
            ))
        }
        _ => Err(WireError::InvalidOp),
    }
}

/// Encodes a single [`BranchInfo`] record into a little-endian byte buffer.
pub fn encode_branch_info(info: &BranchInfo) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::with_capacity(BRANCH_INFO_MIN_LEN + info.scope.len());
    push_branch_info(&mut out, info)?;
    Ok(out)
}

/// Decodes a single [`BranchInfo`] record from a VMO buffer.
pub fn decode_branch_info(bytes: &[u8]) -> Result<BranchInfo, WireError> {
    let mut pos = 0usize;
    let info = read_branch_info(bytes, &mut pos)?;
    if pos != bytes.len() {
        return Err(WireError::TrailingBytes);
    }
    Ok(info)
}

/// Encodes [`BranchStatus`] (`BranchInfo` + `BranchUsage`) into a little-endian byte buffer.
pub fn encode_branch_status(status: &BranchStatus) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::with_capacity(
        BRANCH_STATUS_HEADER_LEN + BRANCH_INFO_MIN_LEN + status.info.scope.len(),
    );
    out.extend_from_slice(&status.usage.own_blocks.to_le_bytes());
    out.extend_from_slice(&status.usage.reclaimable_blocks.to_le_bytes());
    push_branch_info(&mut out, &status.info)?;
    Ok(out)
}

/// Decodes [`BranchStatus`] from a VMO buffer.
pub fn decode_branch_status(bytes: &[u8]) -> Result<BranchStatus, WireError> {
    if bytes.len() < BRANCH_STATUS_HEADER_LEN {
        return Err(WireError::Truncated);
    }
    let usage = BranchUsage {
        own_blocks: read_u64(bytes, 0),
        reclaimable_blocks: read_u64(bytes, 8),
    };
    let mut pos = BRANCH_STATUS_HEADER_LEN;
    let info = read_branch_info(bytes, &mut pos)?;
    if pos != bytes.len() {
        return Err(WireError::TrailingBytes);
    }
    Ok(BranchStatus { info, usage })
}

/// Encodes a list of [`BranchInfo`] records in little-endian format for VMO transfer.
pub fn encode_branch_list(branches: &[BranchInfo]) -> Result<Vec<u8>, WireError> {
    let count = u32::try_from(branches.len()).map_err(|_| WireError::TooLarge)?;
    let mut out = Vec::with_capacity(4 + branches.len() * BRANCH_INFO_MIN_LEN);
    out.extend_from_slice(&count.to_le_bytes());
    for info in branches {
        push_branch_info(&mut out, info)?;
    }
    Ok(out)
}

/// Decodes a little-endian [`BranchInfo`] list from a VMO buffer.
pub fn decode_branch_list(bytes: &[u8]) -> Result<Vec<BranchInfo>, WireError> {
    if bytes.len() < 4 {
        return Err(WireError::Truncated);
    }
    let count = read_u32(bytes, 0) as usize;
    let remaining = bytes.len() - 4;
    if count > remaining / BRANCH_INFO_MIN_LEN {
        return Err(WireError::Truncated);
    }
    let mut out = Vec::with_capacity(count);
    let mut pos = 4usize;
    for _ in 0..count {
        out.push(read_branch_info(bytes, &mut pos)?);
    }
    if pos != bytes.len() {
        return Err(WireError::TrailingBytes);
    }
    Ok(out)
}

/// Encodes a list of [`Change`] records in little-endian format for VMO transfer.
pub fn encode_branch_changes(changes: &[Change]) -> Result<Vec<u8>, WireError> {
    let count = u32::try_from(changes.len()).map_err(|_| WireError::TooLarge)?;
    let mut out = Vec::with_capacity(4 + changes.len() * CHANGE_MIN_LEN);
    out.extend_from_slice(&count.to_le_bytes());
    for change in changes {
        let path_bytes = change.path.as_bytes();
        let path_len = u16::try_from(path_bytes.len()).map_err(|_| WireError::TooLarge)?;
        let (old_path_bytes, old_path_len, mut flags) = match &change.old_path {
            Some(old) => {
                let b = old.as_bytes();
                let len = u16::try_from(b.len()).map_err(|_| WireError::TooLarge)?;
                (b, len, CHANGE_FLAG_OLD_PATH)
            }
            None => (&[][..], 0u16, 0u8),
        };
        if change.old.is_some() {
            flags |= CHANGE_FLAG_OLD_VER;
        }
        if change.new.is_some() {
            flags |= CHANGE_FLAG_NEW_VER;
        }
        out.push(encode_change_kind(change.kind));
        out.push(change.file_kind as u8);
        out.push(flags);
        out.push(0);
        out.extend_from_slice(&path_len.to_le_bytes());
        out.extend_from_slice(&old_path_len.to_le_bytes());
        out.extend_from_slice(path_bytes);
        out.extend_from_slice(old_path_bytes);
        if let Some(ver) = change.old {
            push_version(&mut out, ver);
        }
        if let Some(ver) = change.new {
            push_version(&mut out, ver);
        }
    }
    Ok(out)
}

/// Decodes a little-endian [`Change`] list from a VMO buffer.
pub fn decode_branch_changes(bytes: &[u8]) -> Result<Vec<Change>, WireError> {
    if bytes.len() < 4 {
        return Err(WireError::Truncated);
    }
    let count = read_u32(bytes, 0) as usize;
    let remaining = bytes.len() - 4;
    if count > remaining / CHANGE_MIN_LEN {
        return Err(WireError::Truncated);
    }
    let mut out = Vec::with_capacity(count);
    let mut pos = 4usize;
    for _ in 0..count {
        if bytes.len() - pos < CHANGE_MIN_LEN {
            return Err(WireError::Truncated);
        }
        let kind = decode_change_kind(bytes[pos])?;
        let file_kind = decode_file_kind(bytes[pos + 1])?;
        let flags = bytes[pos + 2];
        if flags & !CHANGE_FLAGS_MASK != 0 {
            return Err(WireError::InvalidFlags);
        }
        if bytes[pos + 3] != 0 {
            return Err(WireError::NonZeroPadding);
        }
        let path_len = usize::from(read_u16(bytes, pos + 4));
        let old_path_len = usize::from(read_u16(bytes, pos + 6));
        if flags & CHANGE_FLAG_OLD_PATH == 0 && old_path_len != 0 {
            return Err(WireError::NonZeroPadding);
        }
        pos += CHANGE_MIN_LEN;

        let path = read_utf8_slice(bytes, &mut pos, path_len)?;
        let old_path = if flags & CHANGE_FLAG_OLD_PATH != 0 {
            Some(read_utf8_slice(bytes, &mut pos, old_path_len)?)
        } else {
            None
        };
        let old = if flags & CHANGE_FLAG_OLD_VER != 0 {
            Some(read_version(bytes, &mut pos)?)
        } else {
            None
        };
        let new = if flags & CHANGE_FLAG_NEW_VER != 0 {
            Some(read_version(bytes, &mut pos)?)
        } else {
            None
        };
        out.push(Change {
            path,
            old_path,
            kind,
            file_kind,
            old,
            new,
        });
    }
    if pos != bytes.len() {
        return Err(WireError::TrailingBytes);
    }
    Ok(out)
}

/// Returns the reply `value1` tag corresponding to `outcome`.
pub const fn merge_outcome_tag(outcome: &MergeOutcome) -> u64 {
    match outcome {
        MergeOutcome::Applied { .. } => MERGE_OUTCOME_APPLIED,
        MergeOutcome::Conflicts(_) => MERGE_OUTCOME_CONFLICTS,
        MergeOutcome::HeadMoved { .. } => MERGE_OUTCOME_HEAD_MOVED,
    }
}

/// Encodes [`MergeOutcome`] (including all settled or blocking [`Conflict`]s) for VMO transfer.
pub fn encode_merge_outcome(outcome: &MergeOutcome) -> Result<Vec<u8>, WireError> {
    let (tag, generation, conflicts): (u8, u64, &[Conflict]) = match outcome {
        MergeOutcome::Applied {
            generation,
            settled,
        } => (MERGE_OUTCOME_APPLIED as u8, *generation, settled),
        MergeOutcome::Conflicts(conflicts) => (MERGE_OUTCOME_CONFLICTS as u8, 0, conflicts),
        MergeOutcome::HeadMoved { generation } => {
            (MERGE_OUTCOME_HEAD_MOVED as u8, *generation, &[])
        }
    };
    let count = u32::try_from(conflicts.len()).map_err(|_| WireError::TooLarge)?;
    let mut out = Vec::with_capacity(MERGE_OUTCOME_HEADER_LEN + conflicts.len() * CONFLICT_MIN_LEN);
    out.push(tag);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&generation.to_le_bytes());
    for conflict in conflicts {
        let path_bytes = conflict.path.as_bytes();
        let path_len = u16::try_from(path_bytes.len()).map_err(|_| WireError::TooLarge)?;
        out.push(encode_conflict_reason(conflict.reason));
        out.push(0);
        out.extend_from_slice(&path_len.to_le_bytes());
        out.extend_from_slice(path_bytes);
    }
    Ok(out)
}

/// Decodes [`MergeOutcome`] from a VMO buffer.
pub fn decode_merge_outcome(bytes: &[u8]) -> Result<MergeOutcome, WireError> {
    if bytes.len() < MERGE_OUTCOME_HEADER_LEN {
        return Err(WireError::Truncated);
    }
    let tag = bytes[0];
    if bytes[1..4] != [0, 0, 0] {
        return Err(WireError::NonZeroPadding);
    }
    let count = read_u32(bytes, 4) as usize;
    let generation = read_u64(bytes, 8);
    let remaining = bytes.len() - MERGE_OUTCOME_HEADER_LEN;
    if count > remaining / CONFLICT_MIN_LEN {
        return Err(WireError::Truncated);
    }

    let mut pos = MERGE_OUTCOME_HEADER_LEN;
    let mut conflicts = Vec::with_capacity(count);
    for _ in 0..count {
        if bytes.len() - pos < CONFLICT_MIN_LEN {
            return Err(WireError::Truncated);
        }
        let reason = decode_conflict_reason(bytes[pos])?;
        if bytes[pos + 1] != 0 {
            return Err(WireError::NonZeroPadding);
        }
        let path_len = usize::from(read_u16(bytes, pos + 2));
        pos += CONFLICT_MIN_LEN;
        let path = read_utf8_slice(bytes, &mut pos, path_len)?;
        conflicts.push(Conflict { path, reason });
    }
    if pos != bytes.len() {
        return Err(WireError::TrailingBytes);
    }

    match u64::from(tag) {
        MERGE_OUTCOME_APPLIED => Ok(MergeOutcome::Applied {
            generation,
            settled: conflicts,
        }),
        MERGE_OUTCOME_CONFLICTS => {
            if generation != 0 {
                return Err(WireError::NonZeroPadding);
            }
            Ok(MergeOutcome::Conflicts(conflicts))
        }
        MERGE_OUTCOME_HEAD_MOVED => {
            if !conflicts.is_empty() {
                return Err(WireError::InvalidValue);
            }
            Ok(MergeOutcome::HeadMoved { generation })
        }
        _ => Err(WireError::InvalidValue),
    }
}

fn push_branch_info(out: &mut Vec<u8>, info: &BranchInfo) -> Result<(), WireError> {
    let scope_bytes = info.scope.as_bytes();
    let scope_len = u16::try_from(scope_bytes.len()).map_err(|_| WireError::TooLarge)?;
    out.extend_from_slice(&info.id.to_le_bytes());
    out.extend_from_slice(&info.generation.to_le_bytes());
    out.extend_from_slice(&info.started_tick.to_le_bytes());
    out.push(encode_branch_state(info.state));
    out.push(0);
    out.extend_from_slice(&scope_len.to_le_bytes());
    out.extend_from_slice(scope_bytes);
    Ok(())
}

fn read_branch_info(bytes: &[u8], pos: &mut usize) -> Result<BranchInfo, WireError> {
    if bytes.len() - *pos < BRANCH_INFO_MIN_LEN {
        return Err(WireError::Truncated);
    }
    let id = read_u64(bytes, *pos);
    let generation = read_u64(bytes, *pos + 8);
    let started_tick = read_u64(bytes, *pos + 16);
    let state = decode_branch_state(bytes[*pos + 24])?;
    if bytes[*pos + 25] != 0 {
        return Err(WireError::NonZeroPadding);
    }
    let scope_len = usize::from(read_u16(bytes, *pos + 26));
    *pos += BRANCH_INFO_MIN_LEN;
    let scope = read_utf8_slice(bytes, pos, scope_len)?;
    Ok(BranchInfo {
        id,
        state,
        scope,
        generation,
        started_tick,
    })
}

fn push_version(out: &mut Vec<u8>, ver: Version) {
    out.extend_from_slice(&ver.ino.to_le_bytes());
    out.extend_from_slice(&ver.size.to_le_bytes());
    out.extend_from_slice(&ver.generation.to_le_bytes());
}

fn read_version(bytes: &[u8], pos: &mut usize) -> Result<Version, WireError> {
    if bytes.len() - *pos < VERSION_ENCODED_LEN {
        return Err(WireError::Truncated);
    }
    let ver = Version {
        ino: read_u64(bytes, *pos),
        size: read_u64(bytes, *pos + 8),
        generation: read_u64(bytes, *pos + 16),
    };
    *pos += VERSION_ENCODED_LEN;
    Ok(ver)
}

fn read_utf8_slice(bytes: &[u8], pos: &mut usize, len: usize) -> Result<String, WireError> {
    if bytes.len() - *pos < len {
        return Err(WireError::Truncated);
    }
    let text =
        core::str::from_utf8(&bytes[*pos..*pos + len]).map_err(|_| WireError::InvalidUtf8)?;
    *pos += len;
    Ok(String::from(text))
}

const fn encode_branch_state(state: BranchState) -> u8 {
    match state {
        BranchState::Open => 1,
        BranchState::Sealed => 2,
        BranchState::Merged => 3,
    }
}

const fn decode_branch_state(raw: u8) -> Result<BranchState, WireError> {
    match raw {
        1 => Ok(BranchState::Open),
        2 => Ok(BranchState::Sealed),
        3 => Ok(BranchState::Merged),
        _ => Err(WireError::InvalidValue),
    }
}

const fn encode_change_kind(kind: ChangeKind) -> u8 {
    match kind {
        ChangeKind::Added => 1,
        ChangeKind::Removed => 2,
        ChangeKind::Modified => 3,
        ChangeKind::Moved { modified: false } => 4,
        ChangeKind::Moved { modified: true } => 5,
    }
}

const fn decode_change_kind(raw: u8) -> Result<ChangeKind, WireError> {
    match raw {
        1 => Ok(ChangeKind::Added),
        2 => Ok(ChangeKind::Removed),
        3 => Ok(ChangeKind::Modified),
        4 => Ok(ChangeKind::Moved { modified: false }),
        5 => Ok(ChangeKind::Moved { modified: true }),
        _ => Err(WireError::InvalidValue),
    }
}

const fn encode_conflict_reason(reason: ConflictReason) -> u8 {
    match reason {
        ConflictReason::BothChanged => 1,
        ConflictReason::NameTaken => 2,
        ConflictReason::FolderMoved => 3,
        ConflictReason::FolderMissing => 4,
        ConflictReason::FolderNotEmpty => 5,
        ConflictReason::OutsideScope => 6,
        ConflictReason::ScopeMoved => 7,
    }
}

const fn decode_conflict_reason(raw: u8) -> Result<ConflictReason, WireError> {
    match raw {
        1 => Ok(ConflictReason::BothChanged),
        2 => Ok(ConflictReason::NameTaken),
        3 => Ok(ConflictReason::FolderMoved),
        4 => Ok(ConflictReason::FolderMissing),
        5 => Ok(ConflictReason::FolderNotEmpty),
        6 => Ok(ConflictReason::OutsideScope),
        7 => Ok(ConflictReason::ScopeMoved),
        _ => Err(WireError::InvalidValue),
    }
}
