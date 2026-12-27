// SPDX-License-Identifier: Apache-2.0
//! Creating, changing, freezing and dropping branches, and the space they may take.

use rustic_rusticfs::{
    BLOCK_SIZE, BranchLimits, BranchState, Change, ChangeKind, Error, FileKind, MAX_BRANCHES,
    MergeOutcome, RusticFs, SnapshotInfo, TreePath, TreeRef,
    format::{load_best_superblock, write_superblock_slot},
    refcount::RefcountAllocator,
    snapshot::{read_snapshot_table, write_snapshot_table},
};

use crate::view::{Fs, listing, new_fs, tree};

fn on(id: u64, path: &str) -> TreePath<'_> {
    TreePath::new(TreeRef::Branch(id), path)
}

fn put(fs: &mut Fs, at: TreePath<'_>, data: &[u8]) {
    if fs.stat(at) == Err(Error::NotFound) {
        fs.create_file(at, 1).expect("create");
    }
    fs.truncate(at, 0, 1).expect("truncate");
    fs.write_at(at, 0, data, 1).expect("write");
}

fn fs_with_work() -> Fs {
    let mut fs = new_fs(1024);
    fs.mkdir("/work", 1).expect("mkdir");
    put(&mut fs, "/work/a".into(), b"one");
    fs
}

#[test]
fn a_branch_and_the_live_tree_do_not_see_each_other() {
    let mut fs = fs_with_work();
    let id = fs.branch_create("/work", 5).expect("create").id;
    put(&mut fs, on(id, "/work/a"), b"two");
    put(&mut fs, on(id, "/work/b"), b"new");
    put(&mut fs, "/work/c".into(), b"live");

    let live = tree(&fs, TreeRef::Live, "/work");
    assert_eq!(
        listing(&live),
        ["/work/", "/work/a = one", "/work/c = live"]
    );
    let head = tree(&fs, TreeRef::Branch(id), "/work");
    assert_eq!(listing(&head), ["/work/", "/work/a = two", "/work/b = new"]);
    let base = tree(&fs, TreeRef::BranchBase(id), "/work");
    assert_eq!(listing(&base), ["/work/", "/work/a = one"]);
    let report = fs.fsck().expect("fsck");
    assert_eq!((report.branches_checked, report.snapshots_checked), (1, 0));
}

#[test]
fn branches_survive_a_remount_with_their_state() {
    let mut fs = fs_with_work();
    let open = fs.branch_create("/work", 5).expect("create").id;
    let sealed = fs.branch_create("/work", 6).expect("create").id;
    let merged = fs.branch_create("/work", 7).expect("create").id;
    put(&mut fs, on(merged, "/work/m"), b"merged");
    fs.branch_seal(sealed).expect("seal");
    let reviewed = fs.branch_seal(merged).expect("seal");
    fs.branch_merge(merged, reviewed, 8).expect("merge");

    let ids = [open, sealed, merged];
    let before = ids.map(|id| fs.branch_info(id).expect("info"));
    let states = before.each_ref().map(|info| info.state);
    let expected = [BranchState::Open, BranchState::Sealed, BranchState::Merged];
    assert_eq!(states, expected);
    assert_eq!(before[0].scope, "/work");
    assert_eq!(before.each_ref().map(|info| info.started_tick), [5, 6, 8]);

    let fs = RusticFs::mount(fs.into_device()).expect("mount");
    assert_eq!(fs.branch_ids(), ids);
    assert_eq!(ids.map(|id| fs.branch_info(id).expect("info")), before);
}

#[test]
fn only_an_open_branch_accepts_changes() {
    let mut fs = fs_with_work();
    let id = fs.branch_create("/work", 5).expect("create").id;
    let generation = fs.branch_seal(id).expect("seal");
    assert_eq!(fs.branch_info(id).expect("info").generation, generation);

    let refused = |fs: &mut Fs, at: TreePath<'_>| {
        let before = fs.stats();
        assert_eq!(fs.write_at(at, 0, b"x", 6), Err(Error::ReadOnly));
        assert_eq!(fs.truncate(at, 0, 6), Err(Error::ReadOnly));
        assert_eq!(fs.unlink(at, 6), Err(Error::ReadOnly));
        assert_eq!(fs.rmdir(at, 6), Err(Error::ReadOnly));
        assert_eq!(fs.rename(at, "/work/z", 6), Err(Error::ReadOnly));
        assert_eq!(fs.hardlink(at, "/work/z", 6), Err(Error::ReadOnly));
        let new = TreePath::new(at.tree, "/work/z");
        assert_eq!(fs.create_file(new, 6), Err(Error::ReadOnly));
        assert_eq!(fs.mkdir(new, 6), Err(Error::ReadOnly));
        assert_eq!(fs.symlink(new, "a", 6), Err(Error::ReadOnly));
        assert_eq!(fs.stats(), before);
    };
    refused(&mut fs, on(id, "/work/a"));
    assert_eq!(fs.branch_seal(id), Err(Error::ReadOnly));
    assert_eq!(fs.branch_refresh(id, 6), Err(Error::ReadOnly));

    fs.branch_unseal(id).expect("unseal");
    refused(&mut fs, TreePath::new(TreeRef::BranchBase(id), "/work/a"));
    put(&mut fs, on(id, "/work/a"), b"two");
    let reviewed = fs.branch_info(id).expect("info").generation;
    fs.branch_merge(id, reviewed, 7).expect("merge");
    refused(&mut fs, on(id, "/work/a"));
    refused(&mut fs, TreePath::new(TreeRef::BranchBase(id), "/work/a"));
    assert_eq!(fs.branch_seal(id), Err(Error::ReadOnly));
    assert_eq!(fs.branch_unseal(id), Err(Error::ReadOnly));
    assert_eq!(fs.branch_merge(id, reviewed, 8), Err(Error::ReadOnly));
    assert_eq!(fs.branch_refresh(id, 8), Err(Error::ReadOnly));
}

#[test]
fn a_merge_only_takes_the_content_that_was_reviewed() {
    let mut fs = fs_with_work();
    let id = fs.branch_create("/work", 5).expect("create").id;
    put(&mut fs, on(id, "/work/a"), b"reviewed");
    let reviewed = fs.branch_seal(id).expect("seal");
    fs.branch_unseal(id).expect("unseal");
    put(&mut fs, on(id, "/work/a"), b"changed later");
    fs.branch_seal(id).expect("seal");

    let live = tree(&fs, TreeRef::Live, "/");
    let generation = fs.branch_info(id).expect("info").generation;
    let outcome = fs.branch_merge(id, reviewed, 6).expect("merge");
    assert_eq!(outcome, MergeOutcome::HeadMoved { generation });
    assert_eq!(tree(&fs, TreeRef::Live, "/"), live);
}

#[test]
fn a_branch_that_does_not_exist_is_not_found() {
    let mut fs = fs_with_work();
    let id = fs.branch_create("/work", 5).expect("create").id;
    fs.branch_drop(id).expect("drop");
    assert_eq!(fs.branch_info(id), Err(Error::NotFound));
    assert_eq!(fs.branch_usage(id), Err(Error::NotFound));
    assert_eq!(fs.branch_changes(id), Err(Error::NotFound));
    assert_eq!(fs.branch_seal(id), Err(Error::NotFound));
    assert_eq!(fs.branch_drop(id), Err(Error::NotFound));
    assert_eq!(fs.branch_merge(id, 1, 6), Err(Error::NotFound));
    assert_eq!(fs.branch_undo(id, 6), Err(Error::NotFound));
    assert_eq!(fs.stat(on(id, "/work/a")), Err(Error::NotFound));
    assert_eq!(fs.unlink(on(id, "/work/a"), 6), Err(Error::NotFound));

    // The number is not given to another branch, not even after mounting again.
    let mut fs = RusticFs::mount(fs.into_device()).expect("mount");
    assert_ne!(fs.branch_create("/work", 7).expect("create").id, id);
}

#[test]
fn a_branch_needs_an_existing_folder() {
    let mut fs = fs_with_work();
    let missing = fs.branch_create("/nothing", 5);
    assert_eq!(missing.map(|info| info.id), Err(Error::NotFound));
    let file = fs.branch_create("/work/a", 5);
    assert_eq!(file.map(|info| info.id), Err(Error::NotDirectory));

    // A link to a folder stands for the folder itself.
    fs.symlink("/link", "/work", 5).expect("symlink");
    assert_eq!(fs.branch_create("/link", 5).expect("create").scope, "/work");
    assert_eq!(fs.branch_create("/", 5).expect("create").scope, "/");
}

#[test]
fn a_volume_holds_a_bounded_number_of_branches() {
    let mut fs = fs_with_work();
    let first = fs.branch_create("/work", 5).expect("create").id;
    for _ in 1..MAX_BRANCHES {
        fs.branch_create("/work", 5).expect("create");
    }
    let full = fs.branch_create("/work", 5).map(|info| info.id);
    assert_eq!(full, Err(Error::QuotaExceeded));
    fs.branch_drop(first).expect("drop");
    fs.branch_create("/work", 5).expect("room again");
    assert_eq!(
        fs.fsck().expect("fsck").branches_checked,
        MAX_BRANCHES as u32
    );
}

#[test]
fn snapshots_and_branches_have_separate_names() {
    let mut fs = fs_with_work();
    fs.snapshot_create("mine", 5).expect("snapshot");
    let id = fs.branch_create("/work", 6).expect("create").id;
    let scope = fs.stat("/work").expect("stat").ino;

    for role in ["base", "head", "sealed", "before", "after"] {
        let name = format!("~{id}.{role}.{scope}");
        let create = fs.snapshot_create(&name, 7).map(|info| info.id);
        assert_eq!(create, Err(Error::InvalidName));
        assert_eq!(fs.snapshot_delete(&name), Err(Error::SnapshotNotFound));
        assert_eq!(fs.snapshot_rollback(&name, 7), Err(Error::SnapshotNotFound));
        assert_eq!(
            fs.snapshot_diff(Some(&name), None),
            Err(Error::SnapshotNotFound)
        );
    }
    let names: Vec<_> = fs.snapshot_list().into_iter().map(|s| s.name).collect();
    assert_eq!(names, ["mine"]);
    assert_eq!(fs.stats().snapshot_count, 1);

    // Going back to an old snapshot does not touch the branch.
    put(&mut fs, on(id, "/work/a"), b"branch");
    fs.snapshot_rollback("mine", 8).expect("rollback");
    let head = tree(&fs, TreeRef::Branch(id), "/work");
    assert_eq!(listing(&head), ["/work/", "/work/a = branch"]);
    fs.fsck().expect("fsck");
}

#[test]
fn dropping_a_branch_gives_its_space_back() {
    let mut fs = fs_with_work();
    let before = fs.stats().used_blocks;
    let id = fs.branch_create("/work", 5).expect("create").id;
    put(&mut fs, on(id, "/work/big"), &[7; 20 * BLOCK_SIZE]);
    let usage = fs.branch_usage(id).expect("usage");
    assert!(usage.own_blocks >= 20, "{usage:?}");
    assert!(usage.reclaimable_blocks >= usage.own_blocks, "{usage:?}");

    let used = fs.stats().used_blocks;
    fs.branch_drop(id).expect("drop");
    assert_eq!(fs.stats().used_blocks, used - usage.reclaimable_blocks);
    assert_eq!(fs.stats().used_blocks, before);
    fs.fsck().expect("fsck");
}

#[test]
fn deleted_live_files_are_held_only_while_a_branch_needs_them() {
    let mut fs = fs_with_work();
    put(&mut fs, "/work/big".into(), &[7; 20 * BLOCK_SIZE]);
    let id = fs.branch_create("/work", 5).expect("create").id;
    fs.unlink("/work/big", 6).expect("unlink");
    // The branch wrote nothing, but it is what keeps the old data on disk.
    let usage = fs.branch_usage(id).expect("usage");
    assert_eq!(usage.own_blocks, 0);
    assert!(usage.reclaimable_blocks >= 20, "{usage:?}");
}

#[test]
fn a_branch_cannot_outgrow_its_share_of_the_volume() {
    let mut fs = fs_with_work();
    fs.set_branch_limits(BranchLimits {
        per_branch: 40,
        all_branches: 60,
    });
    let first = fs.branch_create("/work", 5).expect("create").id;
    let second = fs.branch_create("/work", 5).expect("create").id;
    let big = [7; 25 * BLOCK_SIZE];
    put(&mut fs, on(first, "/work/big"), &big);

    let more = on(first, "/work/more");
    fs.create_file(more, 6).expect("create");
    let before = tree(&fs, TreeRef::Branch(first), "/work");
    assert_eq!(fs.write_at(more, 0, &big, 6), Err(Error::QuotaExceeded));
    assert_eq!(tree(&fs, TreeRef::Branch(first), "/work"), before);

    // The other branch has its own share, but both together have one too.
    put(&mut fs, on(second, "/work/big"), &big);
    let more = on(second, "/work/more");
    fs.create_file(more, 6).expect("create");
    let small = [7; 10 * BLOCK_SIZE];
    assert_eq!(fs.write_at(more, 0, &small, 6), Err(Error::QuotaExceeded));

    // The live tree has no such limit, and what a branch deletes no longer counts.
    put(&mut fs, "/work/live".into(), &[7; 60 * BLOCK_SIZE]);
    fs.unlink(on(first, "/work/big"), 7).expect("unlink");
    fs.write_at(more, 0, &small, 7).expect("room again");
    fs.fsck().expect("fsck");
}

#[test]
fn the_space_of_a_branch_is_known_again_after_mounting() {
    let mut fs = fs_with_work();
    let id = fs.branch_create("/work", 5).expect("create").id;
    put(&mut fs, on(id, "/work/big"), &[7; 25 * BLOCK_SIZE]);
    let own = fs.branch_usage(id).expect("usage").own_blocks;

    let mut fs = RusticFs::mount(fs.into_device()).expect("mount");
    assert_eq!(fs.branch_usage(id).expect("usage").own_blocks, own);
    fs.set_branch_limits(BranchLimits {
        per_branch: own + 5,
        all_branches: own + 5,
    });
    let more = on(id, "/work/more");
    fs.create_file(more, 6).expect("create");
    let big = [7; 25 * BLOCK_SIZE];
    assert_eq!(fs.write_at(more, 0, &big, 6), Err(Error::QuotaExceeded));
}

#[test]
fn running_out_of_disk_leaves_a_branch_as_it_was() {
    let mut fs = new_fs(64);
    fs.mkdir("/work", 1).expect("mkdir");
    let id = fs.branch_create("/work", 2).expect("create").id;
    fs.set_branch_limits(BranchLimits {
        per_branch: 1000,
        all_branches: 1000,
    });
    let big = on(id, "/work/big");
    fs.create_file(big, 3).expect("create");
    let before = tree(&fs, TreeRef::Branch(id), "/work");
    let too_much = [7; 80 * BLOCK_SIZE];
    assert_eq!(fs.write_at(big, 0, &too_much, 4), Err(Error::NoSpace));
    assert_eq!(tree(&fs, TreeRef::Branch(id), "/work"), before);
    fs.fsck().expect("fsck");
    fs.write_at(big, 0, b"small", 5).expect("write");
}

#[test]
fn changes_are_listed_the_way_a_person_would_describe_them() {
    let mut fs = fs_with_work();
    for name in ["edited", "deleted", "renamed", "saved", "both", "same"] {
        put(&mut fs, format!("/work/{name}").as_str().into(), b"old");
    }
    fs.mkdir("/work/folder", 2).expect("mkdir");
    put(&mut fs, "/work/folder/inside".into(), b"old");
    put(&mut fs, "/work/folder/quiet".into(), b"old");
    fs.mkdir("/work/gone", 2).expect("mkdir");
    put(&mut fs, "/work/gone/inside".into(), b"old");
    let id = fs.branch_create("/work", 5).expect("create").id;
    assert_eq!(fs.branch_changes(id).expect("changes"), []);

    put(&mut fs, on(id, "/work/edited"), b"longer text");
    fs.unlink(on(id, "/work/deleted"), 6).expect("unlink");
    fs.rename(on(id, "/work/renamed"), "/work/renamed2", 6)
        .expect("rename");
    fs.rename(on(id, "/work/both"), "/work/both2", 6)
        .expect("rename");
    put(&mut fs, on(id, "/work/both2"), b"longer text");
    // Editors save by writing a new file and renaming it over the old one.
    put(&mut fs, on(id, "/work/saved.tmp"), b"longer text");
    fs.rename(on(id, "/work/saved.tmp"), "/work/saved", 6)
        .expect("rename");
    fs.rename(on(id, "/work/folder"), "/work/folder2", 6)
        .expect("rename");
    put(&mut fs, on(id, "/work/folder2/inside"), b"longer text");
    fs.unlink(on(id, "/work/gone/inside"), 6).expect("unlink");
    fs.rmdir(on(id, "/work/gone"), 6).expect("rmdir");
    fs.mkdir(on(id, "/work/new"), 6).expect("mkdir");
    put(&mut fs, on(id, "/work/new/file"), b"longer text");
    fs.symlink(on(id, "/work/link"), "new/file", 6)
        .expect("symlink");

    let changes = fs.branch_changes(id).expect("changes");
    let lines: Vec<_> = changes.iter().map(describe).collect();
    assert_eq!(
        lines,
        [
            "moved /work/both -> /work/both2, modified (3 -> 11)",
            "removed /work/deleted (3 -> -)",
            "modified /work/edited (3 -> 11)",
            "moved /work/folder -> /work/folder2 (folder)",
            "modified /work/folder/inside -> /work/folder2/inside (3 -> 11)",
            "removed /work/gone (folder)",
            "removed /work/gone/inside (3 -> -)",
            "added /work/link (- -> 8)",
            "added /work/new (folder)",
            "added /work/new/file (- -> 11)",
            "moved /work/renamed -> /work/renamed2 (3 -> 3)",
            "modified /work/saved (3 -> 11)",
        ]
    );
    for change in &changes {
        let now = fs.lstat(on(id, &change.path));
        assert_eq!(
            now.ok().map(|stat| (stat.ino, stat.size, stat.generation)),
            change.new.map(|new| (new.ino, new.size, new.generation)),
            "{change:?}"
        );
    }
}

fn describe(change: &Change) -> String {
    let path = match &change.old_path {
        Some(old) => format!("{old} -> {}", change.path),
        None => change.path.clone(),
    };
    let size = |side: Option<rustic_rusticfs::Version>| {
        side.map_or("-".to_string(), |version| version.size.to_string())
    };
    let detail = match change.file_kind {
        FileKind::Directory => "folder".to_string(),
        _ => format!("{} -> {}", size(change.old), size(change.new)),
    };
    match change.kind {
        ChangeKind::Added => format!("added {path} ({detail})"),
        ChangeKind::Removed => format!("removed {path} ({detail})"),
        ChangeKind::Modified => format!("modified {path} ({detail})"),
        ChangeKind::Moved { modified: false } => format!("moved {path} ({detail})"),
        ChangeKind::Moved { modified: true } => format!("moved {path}, modified ({detail})"),
    }
}

/// Injects raw snapshot entries (simulating a legacy v5.0 volume that permitted `~`-prefixed
/// snapshot names) while keeping refcounts and checksums exact.
fn inject_legacy_snapshots(
    fs: Fs,
    entries: &[(u64, &str, Option<u64>)],
    next_snap_id: Option<u64>,
) -> Fs {
    let mut dev = fs.into_device();
    let (mut sb, _) = load_best_superblock(&dev).expect("sb");
    let (mut snaps, _) =
        read_snapshot_table(&dev, sb.snap_table_block, sb.total_blocks).expect("read snaps");
    let alloc = RefcountAllocator::from_committed(
        sb.refcount_root_block,
        sb.refcount_height,
        sb.total_blocks,
        sb.used_blocks,
    );
    let mut tx = alloc.begin_tx();
    for &(id, name, root_override) in entries {
        let root = root_override.unwrap_or(sb.root_tree_block);
        tx.inc_ref(&dev, root).expect("inc_ref");
        snaps.push(SnapshotInfo {
            id,
            name: name.to_string(),
            root_tree_block: root,
            generation: sb.generation,
            created_tick: 1,
        });
    }
    let new_snap_blk =
        write_snapshot_table(&mut dev, &mut tx, &snaps, Some(sb.snap_table_block)).expect("write");
    sb.generation += 1;
    let rc = tx.commit(&mut dev, sb.generation).expect("commit rc");
    sb.snap_table_block = new_snap_blk;
    sb.refcount_root_block = rc.root_block;
    sb.used_blocks = rc.used_blocks;
    if let Some(next_id) = next_snap_id {
        sb.next_snap_id = next_id;
    }
    write_superblock_slot(&mut dev, sb.slot(), &sb).expect("write sb");
    RusticFs::mount(dev).expect("remount legacy volume")
}

#[test]
fn legacy_tilde_snapshots_do_not_collide_with_branches() {
    let fs = fs_with_work();
    let work_ino = fs.stat("/work").expect("work").ino;
    let base_name = format!("~1.base.{work_ino}");
    let sealed_name = format!("~2.sealed.{work_ino}");

    // Simulate a legacy v5.0 volume holding `~1.base.<ino>` and `~2.sealed.<ino>` as ordinary
    // snapshots when `next_snap_id` would otherwise pick id 1 or 2.
    let mut fs = inject_legacy_snapshots(
        fs,
        &[(10, &base_name, None), (11, &sealed_name, None)],
        Some(1),
    );
    assert!(fs.branch_ids().is_empty());
    let snap_names: Vec<_> = fs.snapshot_list().into_iter().map(|s| s.name).collect();
    assert_eq!(snap_names, [base_name.clone(), sealed_name.clone()]);
    fs.fsck().expect("fsck legacy volume");

    let b1 = fs.branch_create("/work", 5).expect("create b1").id;
    assert_ne!(b1, 1);
    assert_ne!(b1, 2);
    put(&mut fs, on(b1, "/work/a"), b"edited");
    let reviewed = fs.branch_seal(b1).expect("seal b1");
    fs.branch_unseal(b1).expect("unseal b1");
    let reviewed2 = fs.branch_seal(b1).expect("reseal b1");
    assert_eq!(reviewed, reviewed2);
    let outcome = fs.branch_merge(b1, reviewed2, 6).expect("merge b1");
    assert!(
        matches!(outcome, MergeOutcome::Applied { .. }),
        "{outcome:?}"
    );

    // Also test a volume where a single legacy snapshot `~2.sealed.<ino>` has entry id 1 and
    // `next_snap_id == 2`, matching exact v5.0 sequential snapshot ID allocation.
    let fs = RusticFs::mount(fs.into_device()).expect("remount after merge");
    let report = fs.fsck().expect("fsck after remount");
    assert_eq!((report.branches_checked, report.snapshots_checked), (1, 2));

    let fs2 = fs_with_work();
    let work_ino2 = fs2.stat("/work").expect("work").ino;
    let legacy_sealed = format!("~2.sealed.{work_ino2}");
    let mut fs2 = inject_legacy_snapshots(fs2, &[(1, &legacy_sealed, None)], Some(2));
    let b2 = fs2.branch_create("/work", 5).expect("create b2").id;
    assert_ne!(b2, 2);
    fs2.branch_seal(b2).expect("seal b2 without collision");
    let fs2 = RusticFs::mount(fs2.into_device()).expect("remount fs2");
    let report2 = fs2.fsck().expect("fsck fs2");
    assert_eq!(
        (report2.branches_checked, report2.snapshots_checked),
        (1, 1)
    );
}

#[test]
fn legacy_tilde_snapshot_pair_for_non_directory_stays_ordinary_snapshots() {
    let mut fs = fs_with_work();
    let file_ino = fs.stat("/work/a").expect("file").ino;
    fs.mkdir("/work/temp_dir", 2).expect("mkdir");
    let temp_dir_ino = fs.stat("/work/temp_dir").expect("temp_dir").ino;
    let (sb_with_dir, _) = load_best_superblock(fs.device()).expect("sb with dir");
    // Pin the tree containing `temp_dir` via an ordinary snapshot so its root stays live.
    fs.snapshot_create("pin_dir", 3).expect("pin");
    fs.rmdir("/work/temp_dir", 4).expect("rmdir");

    let file_base = format!("~7.base.{file_ino}");
    let file_head = format!("~7.head.{file_ino}");
    let missing_base = "~8.base.9999";
    let missing_head = "~8.head.9999";
    let half_base = format!("~9.base.{temp_dir_ino}");
    let half_head = format!("~9.head.{temp_dir_ino}");

    let mut fs = inject_legacy_snapshots(
        fs,
        &[
            (20, &file_base, None),
            (21, &file_head, None),
            (22, missing_base, None),
            (23, missing_head, None),
            (24, &half_base, Some(sb_with_dir.root_tree_block)),
            (25, &half_head, None),
        ],
        Some(7),
    );

    assert!(fs.branch_ids().is_empty());
    let report = fs.fsck().expect("fsck with non-dir legacy pairs");
    assert_eq!(report.branches_checked, 0);
    assert_eq!(report.snapshots_checked, 7);

    // Creating a real branch skips ids 7, 8, 9 cleanly and passes fsck.
    let bid = fs.branch_create("/work", 5).expect("create").id;
    assert!(bid != 7 && bid != 8 && bid != 9, "bid={bid}");
    fs.fsck().expect("fsck after branch_create");

    // The legacy pairs remain deletable ordinary snapshots.
    for name in [
        file_base.as_str(),
        file_head.as_str(),
        missing_base,
        missing_head,
        half_base.as_str(),
        half_head.as_str(),
    ] {
        fs.snapshot_delete(name).expect("delete legacy snap");
    }
    let report = fs.fsck().expect("fsck after cleanup");
    assert_eq!((report.branches_checked, report.snapshots_checked), (1, 1));
}

#[test]
fn hardlink_changes_report_every_surviving_link_and_exact_old_path() {
    let mut fs = fs_with_work();
    // 1. Rename one link of a 2-link file and modify its data.
    put(&mut fs, "/work/h1".into(), b"old");
    fs.hardlink("/work/h1", "/work/h2", 2).expect("ln h2");
    // 2. Unlink one link of a 2-link file and modify data (both lexicographical orders).
    put(&mut fs, "/work/u1".into(), b"old");
    fs.hardlink("/work/u1", "/work/u2", 2).expect("ln u2");
    put(&mut fs, "/work/v1".into(), b"old");
    fs.hardlink("/work/v1", "/work/v2", 2).expect("ln v2");
    // 3. Unlink one link while the surviving link's parent folder is renamed and data modified.
    fs.mkdir("/work/dir", 2).expect("mkdir dir");
    put(&mut fs, "/work/dir/k1".into(), b"old");
    fs.hardlink("/work/dir/k1", "/work/k2", 2).expect("ln k2");
    // 4. Replace both old links with a fresh third link and modify data.
    put(&mut fs, "/work/r1".into(), b"old");
    fs.hardlink("/work/r1", "/work/r2", 2).expect("ln r2");

    let id = fs.branch_create("/work", 5).expect("create").id;

    fs.rename(on(id, "/work/h1"), "/work/h1_moved", 6)
        .expect("rename h1");
    put(&mut fs, on(id, "/work/h1_moved"), b"updated");

    fs.unlink(on(id, "/work/u2"), 6).expect("unlink u2");
    put(&mut fs, on(id, "/work/u1"), b"updated");

    fs.unlink(on(id, "/work/v1"), 6).expect("unlink v1");
    put(&mut fs, on(id, "/work/v2"), b"updated");

    fs.rename(on(id, "/work/dir"), "/work/dir2", 6)
        .expect("rename dir");
    fs.unlink(on(id, "/work/k2"), 6).expect("unlink k2");
    put(&mut fs, on(id, "/work/dir2/k1"), b"updated");

    fs.hardlink(on(id, "/work/r1"), "/work/r3", 6)
        .expect("ln r3");
    fs.unlink(on(id, "/work/r1"), 6).expect("unlink r1");
    fs.unlink(on(id, "/work/r2"), 6).expect("unlink r2");
    put(&mut fs, on(id, "/work/r3"), b"updated");

    let changes = fs.branch_changes(id).expect("changes");
    let lines: Vec<_> = changes.iter().map(describe).collect();
    assert_eq!(
        lines,
        [
            "moved /work/dir -> /work/dir2 (folder)",
            "modified /work/dir/k1 -> /work/dir2/k1 (3 -> 7)",
            "moved /work/h1 -> /work/h1_moved, modified (3 -> 7)",
            "modified /work/h2 (3 -> 7)",
            "removed /work/k2 (3 -> -)",
            "removed /work/r1 (3 -> -)",
            "removed /work/r2 (3 -> -)",
            "added /work/r3 (- -> 7)",
            "modified /work/u1 (3 -> 7)",
            "removed /work/u2 (3 -> -)",
            "removed /work/v1 (3 -> -)",
            "modified /work/v2 (3 -> 7)",
        ]
    );
    // Double-check `old_path` is strictly `None` for in-place modified surviving links.
    for path in ["/work/h2", "/work/u1", "/work/v2"] {
        let change = changes
            .iter()
            .find(|c| c.path == path)
            .expect("missing change");
        assert_eq!(change.kind, ChangeKind::Modified);
        assert_eq!(change.old_path, None, "{change:?}");
    }
    fs.fsck().expect("fsck");
}

#[test]
fn truncate_rename_and_refresh_respect_branch_limits() {
    let mut fs = fs_with_work();
    put(&mut fs, "/work/big".into(), &[9u8; 25 * BLOCK_SIZE]);

    // 1. With per_branch = 0, truncate (growing or CoW-allocating) and rename cannot bypass quota.
    let zero_id = fs.branch_create("/work", 5).expect("create").id;
    fs.set_branch_limits(BranchLimits {
        per_branch: 0,
        all_branches: 0,
    });
    let before = tree(&fs, TreeRef::Branch(zero_id), "/work");
    assert_eq!(
        fs.truncate(on(zero_id, "/work/big"), 30 * BLOCK_SIZE as u64, 6),
        Err(Error::QuotaExceeded)
    );
    assert_eq!(
        fs.truncate(on(zero_id, "/work/big"), 100, 6),
        Err(Error::QuotaExceeded)
    );
    assert_eq!(
        fs.rename(on(zero_id, "/work/big"), "/work/big_moved", 6),
        Err(Error::QuotaExceeded)
    );
    assert_eq!(tree(&fs, TreeRef::Branch(zero_id), "/work"), before);
    fs.branch_drop(zero_id).expect("drop");

    // 2. branch_refresh must reject ownership growth exceeding per_branch when live drops a file
    //    that the branch kept under a new name (transferring sole ownership to branch head).
    fs.set_branch_limits(BranchLimits {
        per_branch: 10,
        all_branches: 10,
    });
    let id = fs.branch_create("/work", 6).expect("create").id;
    fs.rename(on(id, "/work/big"), "/work/big_kept", 7)
        .expect("rename within small metadata quota");
    fs.unlink("/work/big", 8).expect("live unlink");

    let head_before = tree(&fs, TreeRef::Branch(id), "/work");
    assert_eq!(fs.branch_refresh(id, 9), Err(Error::QuotaExceeded));
    assert_eq!(tree(&fs, TreeRef::Branch(id), "/work"), head_before);
    fs.fsck().expect("fsck after rejected refresh");

    fs.set_branch_limits(BranchLimits {
        per_branch: 40,
        all_branches: 40,
    });
    let outcome = fs.branch_refresh(id, 10).expect("refresh with higher cap");
    assert!(
        matches!(outcome, MergeOutcome::Applied { .. }),
        "{outcome:?}"
    );
    assert!(fs.branch_usage(id).expect("usage").own_blocks >= 25);
    fs.fsck().expect("fsck after accepted refresh");
}
