// SPDX-License-Identifier: Apache-2.0
//! Key-level comparison of two Copy-on-Write B+Trees that skips every subtree they share.

use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::block::BlockDevice;
use crate::btree::{Node, read_node};
use crate::error::Error;

/// A raw key-level difference between two CoW B+Tree roots.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawDiff {
    pub key: Vec<u8>,
    pub old_val: Option<Vec<u8>>,
    pub new_val: Option<Vec<u8>>,
}

struct StackEntry {
    blk: u64,
    state: FrameState,
}

enum FrameState {
    Unloaded,
    Internal {
        children: Vec<u64>,
        child_idx: usize,
    },
    Leaf {
        entries: Vec<(Vec<u8>, Vec<u8>)>,
        entry_idx: usize,
    },
}

struct DiffCursor {
    stack: Vec<StackEntry>,
}

impl DiffCursor {
    fn new(root_blk: u64) -> Self {
        Self {
            stack: vec![StackEntry {
                blk: root_blk,
                state: FrameState::Unloaded,
            }],
        }
    }

    fn top_is_unloaded(&self) -> bool {
        matches!(
            self.stack.last(),
            Some(StackEntry {
                state: FrameState::Unloaded,
                ..
            })
        )
    }

    /// Lists `(frame_index, block)` for every frame at whose exact beginning this cursor sits
    /// (ordered from shallowest/largest subtree to deepest).
    fn start_blocks(&self) -> Vec<(usize, u64)> {
        let Some(top) = self.stack.last() else {
            return Vec::new();
        };
        let top_at_start = match &top.state {
            FrameState::Unloaded => true,
            FrameState::Leaf { entry_idx, .. } => *entry_idx == 0,
            FrameState::Internal { .. } => false,
        };
        if !top_at_start {
            return Vec::new();
        }

        let mut rev = Vec::new();
        let mut idx = self.stack.len() - 1;
        rev.push((idx, self.stack[idx].blk));
        while idx > 0 {
            let parent_idx = idx - 1;
            match &self.stack[parent_idx].state {
                FrameState::Internal { child_idx: 0, .. } => {
                    rev.push((parent_idx, self.stack[parent_idx].blk));
                    idx = parent_idx;
                }
                _ => break,
            }
        }
        rev.reverse();
        rev
    }

    fn skip_frame(&mut self, frame_idx: usize) {
        self.stack.truncate(frame_idx);
        self.advance_parent();
    }

    fn advance_parent(&mut self) {
        while let Some(top) = self.stack.last_mut() {
            match &mut top.state {
                FrameState::Internal {
                    children,
                    child_idx,
                } => {
                    if *child_idx + 1 < children.len() {
                        *child_idx += 1;
                        let next_blk = children[*child_idx];
                        self.stack.push(StackEntry {
                            blk: next_blk,
                            state: FrameState::Unloaded,
                        });
                        return;
                    }
                    self.stack.pop();
                }
                _ => {
                    self.stack.pop();
                }
            }
        }
    }

    fn expand_top<D: BlockDevice>(&mut self, dev: &D, total_blocks: u64) -> Result<(), Error> {
        let Some(top_idx) = self.stack.len().checked_sub(1) else {
            return Ok(());
        };
        if !matches!(self.stack[top_idx].state, FrameState::Unloaded) {
            return Ok(());
        }
        let blk = self.stack[top_idx].blk;
        match read_node(dev, blk, None, total_blocks)? {
            Node::Leaf { entries } => {
                if entries.is_empty() {
                    self.skip_frame(top_idx);
                } else {
                    self.stack[top_idx].state = FrameState::Leaf {
                        entries,
                        entry_idx: 0,
                    };
                }
            }
            Node::Internal { children, .. } => {
                let first_child = children[0];
                self.stack[top_idx].state = FrameState::Internal {
                    children,
                    child_idx: 0,
                };
                self.stack.push(StackEntry {
                    blk: first_child,
                    state: FrameState::Unloaded,
                });
            }
        }
        Ok(())
    }

    fn peek_entry(&self) -> Option<(&[u8], &[u8])> {
        match self.stack.last()? {
            StackEntry {
                state: FrameState::Leaf { entries, entry_idx },
                ..
            } => entries
                .get(*entry_idx)
                .map(|(k, v)| (k.as_slice(), v.as_slice())),
            _ => None,
        }
    }

    fn advance_entry(&mut self) {
        let exhausted = match self.stack.last_mut() {
            Some(StackEntry {
                state: FrameState::Leaf { entries, entry_idx },
                ..
            }) => {
                *entry_idx += 1;
                *entry_idx >= entries.len()
            }
            _ => true,
        };
        if exhausted {
            self.stack.pop();
            self.advance_parent();
        }
    }
}

fn find_shared_start(ca: &DiffCursor, cb: &DiffCursor) -> Option<(usize, usize)> {
    let sa = ca.start_blocks();
    if sa.is_empty() {
        return None;
    }
    let sb = cb.start_blocks();
    if sb.is_empty() {
        return None;
    }
    for &(fa, ba) in &sa {
        for &(fb, bb) in &sb {
            if ba == bb {
                return Some((fa, fb));
            }
        }
    }
    None
}

/// Receives `(key, value in the first tree, value in the second tree)`.
pub type DifferenceVisitor<'v> =
    dyn FnMut(&[u8], Option<&[u8]>, Option<&[u8]>) -> Result<(), Error> + 'v;

/// Reports every key whose value differs between two trees, in key order.
///
/// Shared subtrees (`block_a == block_b`) are skipped without reading their blocks. `emit` may
/// stop the walk by returning an error.
pub fn for_each_difference<D: BlockDevice>(
    dev: &D,
    root_a: u64,
    root_b: u64,
    total_blocks: u64,
    emit: &mut DifferenceVisitor<'_>,
) -> Result<(), Error> {
    if root_a == root_b {
        return Ok(());
    }

    let mut ca = DiffCursor::new(root_a);
    let mut cb = DiffCursor::new(root_b);

    loop {
        if let Some((fa, fb)) = find_shared_start(&ca, &cb) {
            ca.skip_frame(fa);
            cb.skip_frame(fb);
            continue;
        }

        if ca.top_is_unloaded() || cb.top_is_unloaded() {
            ca.expand_top(dev, total_blocks)?;
            cb.expand_top(dev, total_blocks)?;
            continue;
        }

        let order = match (ca.peek_entry(), cb.peek_entry()) {
            (None, None) => return Ok(()),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (Some((ka, _)), Some((kb, _))) => ka.cmp(kb),
        };
        match (order, ca.peek_entry(), cb.peek_entry()) {
            (Ordering::Less, Some((ka, va)), _) => emit(ka, Some(va), None)?,
            (Ordering::Greater, _, Some((kb, vb))) => emit(kb, None, Some(vb))?,
            (Ordering::Equal, Some((ka, va)), Some((_, vb))) if va != vb => {
                emit(ka, Some(va), Some(vb))?;
            }
            _ => {}
        }
        if order != Ordering::Greater {
            ca.advance_entry();
        }
        if order != Ordering::Less {
            cb.advance_entry();
        }
    }
}

/// Collects every key-level difference between two trees in key order.
pub fn diff_trees<D: BlockDevice>(
    dev: &D,
    root_a: u64,
    root_b: u64,
    total_blocks: u64,
) -> Result<Vec<RawDiff>, Error> {
    let mut diffs = Vec::new();
    for_each_difference(
        dev,
        root_a,
        root_b,
        total_blocks,
        &mut |key, old_val, new_val| {
            diffs.push(RawDiff {
                key: key.to_vec(),
                old_val: old_val.map(<[u8]>::to_vec),
                new_val: new_val.map(<[u8]>::to_vec),
            });
            Ok(())
        },
    )?;
    Ok(diffs)
}
