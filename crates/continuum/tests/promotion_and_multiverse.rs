// SPDX-License-Identifier: Apache-2.0
//! Integration tests covering Wave 2 / M122 Part 2 over real `RusticFs<MemoryBlockDevice>`:
//! - `#356`: Exact-approval atomic 3-way promotion, conflict abort, idempotency, cancel,
//!   crash-boundary injection (`BeforeSeal`, `BeforeMerge`, `AfterMergeBeforeJournal`),
//!   restart reconciliation, post-commit verification, and `branch_undo` preservation.
//! - `#302`: Isolated multi-branch Multiverse trials, side-by-side comparison, selective merge
//!   with combined-check digest, external-action blocking, honest discard reporting, mid-test
//!   termination, and quota exhaustion + branch reclamation.

mod promotion_and_multiverse {
    pub mod multiverse_tests;
    pub mod promotion_tests;

    use rustic_agent::continuum_privacy::CallerAuthView;
    use rustic_rusticfs::{FileKind, MemoryBlockDevice, RusticFs, TreePath, TreeRef};

    pub const WORKSPACE: &str = "/workspace";

    pub fn format_fs(blocks: usize) -> RusticFs<MemoryBlockDevice> {
        let dev = MemoryBlockDevice::new(blocks);
        RusticFs::format(dev, blocks as u64).expect("format RusticFs")
    }

    pub fn ensure_dir(fs: &mut RusticFs<MemoryBlockDevice>, tree: TreeRef, path: &str, tick: u64) {
        if fs.stat(TreePath::new(tree, path)).is_err() {
            fs.mkdir(TreePath::new(tree, path), tick).expect("mkdir");
        }
    }

    pub fn write_file(
        fs: &mut RusticFs<MemoryBlockDevice>,
        tree: TreeRef,
        path: &str,
        content: &[u8],
        tick: u64,
    ) {
        match fs.stat(TreePath::new(tree, path)) {
            Ok(st) if st.kind == FileKind::File => {
                fs.truncate(TreePath::new(tree, path), 0, tick)
                    .expect("truncate");
                if !content.is_empty() {
                    fs.write_at(TreePath::new(tree, path), 0, content, tick)
                        .expect("write_at");
                }
            }
            _ => {
                fs.create_file(TreePath::new(tree, path), tick)
                    .expect("create_file");
                if !content.is_empty() {
                    fs.write_at(TreePath::new(tree, path), 0, content, tick)
                        .expect("write_at");
                }
            }
        }
    }

    pub fn read_file(fs: &RusticFs<MemoryBlockDevice>, tree: TreeRef, path: &str) -> Vec<u8> {
        let st = fs.stat(TreePath::new(tree, path)).expect("stat");
        let mut buf = vec![0u8; st.size as usize];
        if !buf.is_empty() {
            let n = fs
                .read_at(TreePath::new(tree, path), 0, &mut buf)
                .expect("read_at");
            buf.truncate(n);
        }
        buf
    }

    pub fn seed_five_doc_workspace(fs: &mut RusticFs<MemoryBlockDevice>) {
        ensure_dir(fs, TreeRef::Live, WORKSPACE, 1);
        ensure_dir(fs, TreeRef::Live, "/workspace/docs", 1);
        ensure_dir(fs, TreeRef::Live, "/workspace/dist", 1);
        write_file(
            fs,
            TreeRef::Live,
            "/workspace/deps.toml",
            b"dep = \"B\"\n",
            2,
        );
        write_file(
            fs,
            TreeRef::Live,
            "/workspace/README.md",
            b"# Project README (mission 1 independent edit)\n",
            3,
        );
        write_file(
            fs,
            TreeRef::Live,
            "/workspace/docs/intro.md",
            b"Intro v0\n",
            4,
        );
        write_file(
            fs,
            TreeRef::Live,
            "/workspace/docs/notes.md",
            b"Human notes v1\n",
            5,
        );
        write_file(
            fs,
            TreeRef::Live,
            "/workspace/dist/bundle.txt",
            b"bundle built with dep=B\n",
            6,
        );
    }

    pub fn workspace_caller() -> CallerAuthView {
        CallerAuthView::scoped("space-alpha", vec![WORKSPACE.to_string()])
    }
}
