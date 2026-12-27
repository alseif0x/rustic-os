// SPDX-License-Identifier: Apache-2.0
//! What a tree looks like from the outside, for comparing trees with each other.

use std::collections::BTreeMap;

use rustic_rusticfs::{
    BlockDevice, FileKind, MemoryBlockDevice, RusticFs, Stat, TreePath, TreeRef,
};

pub type Fs = RusticFs<MemoryBlockDevice>;

/// One object of a tree with everything a program can learn about it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Node {
    pub stat: Stat,
    /// Content of a file, target of a symbolic link, nothing for a folder.
    pub data: Vec<u8>,
}

/// Every object below a folder, by path.
pub type Tree = BTreeMap<String, Node>;

pub fn new_fs(blocks: u64) -> Fs {
    RusticFs::format(MemoryBlockDevice::new(blocks as usize), blocks).expect("format")
}

/// Reads everything below `at`, the folder itself included.
pub fn tree<D: BlockDevice>(fs: &RusticFs<D>, tree: TreeRef, at: &str) -> Tree {
    let mut nodes = Tree::new();
    let mut pending = vec![at.to_string()];
    while let Some(path) = pending.pop() {
        let here = TreePath::new(tree, &path);
        let stat = fs.lstat(here).expect("stat");
        let data = match stat.kind {
            FileKind::File => fs.read_all(here).expect("read"),
            FileKind::Symlink => fs.readlink(here).expect("readlink").into_bytes(),
            FileKind::Directory => {
                for entry in fs.readdir(here).expect("readdir") {
                    pending.push(join(&path, &entry.name));
                }
                Vec::new()
            }
        };
        nodes.insert(path, Node { stat, data });
    }
    nodes
}

pub fn join(folder: &str, name: &str) -> String {
    format!("{}/{name}", folder.trim_end_matches('/'))
}

/// `path = content` lines, for comparing with a short literal. Folders end in a slash.
pub fn listing(tree: &Tree) -> Vec<String> {
    tree.iter()
        .map(|(path, node)| match node.stat.kind {
            FileKind::Directory => format!("{}/", path.trim_end_matches('/')),
            FileKind::File => format!("{path} = {}", String::from_utf8_lossy(&node.data)),
            FileKind::Symlink => format!("{path} -> {}", String::from_utf8_lossy(&node.data)),
        })
        .collect()
}
