// SPDX-License-Identifier: Apache-2.0
//! What happens when a branch and the live tree change the same things.
//!
//! Each case is written as three short scripts: what exists when the branch starts, what the
//! branch does and what somebody else does to the live tree in the meantime.

use rustic_rusticfs::{Conflict, ConflictReason, Error, FileKind, MergeOutcome, TreePath, TreeRef};

use crate::view::{Fs, listing, new_fs, tree};

const FOLDER: &str = "/work";

fn full(path: &str) -> String {
    match path.strip_prefix('/') {
        Some(_) => path.to_string(),
        None => format!("{FOLDER}/{path}"),
    }
}

/// Runs commands separated by `;` on one tree. Paths are relative to the folder of the branch.
fn run(fs: &mut Fs, on: TreeRef, script: &str) {
    for command in script.split(';').map(str::trim).filter(|c| !c.is_empty()) {
        let words: Vec<&str> = command.split_whitespace().collect();
        let first = full(words[1]);
        let second = words.get(2).map(|word| full(word)).unwrap_or_default();
        let at = TreePath::new(on, &first);
        let done = match words[0] {
            "mkdir" => fs.mkdir(at, 7).map(drop),
            "rm" => fs.unlink(at, 7),
            "rmdir" => fs.rmdir(at, 7),
            "mv" => fs.rename(at, &second, 7),
            "ln" => fs.hardlink(at, &second, 7).map(drop),
            // Changes the file in place.
            "write" => write(fs, at, words[2]),
            // Replaces the file with a new one, as most editors do.
            "save" => {
                let temporary = format!("{first}.tmp");
                write(fs, TreePath::new(on, &temporary), words[2])
                    .and_then(|()| fs.rename(TreePath::new(on, &temporary), &first, 7))
            }
            other => panic!("unknown command {other}"),
        };
        done.unwrap_or_else(|err| panic!("{command}: {err}"));
    }
}

fn write(fs: &mut Fs, at: TreePath<'_>, text: &str) -> Result<(), Error> {
    if fs.stat(at) == Err(Error::NotFound) {
        fs.create_file(at, 7)?;
    }
    fs.truncate(at, 0, 7)?;
    fs.write_at(at, 0, text.as_bytes(), 7).map(drop)
}

fn start(base: &str) -> (Fs, u64) {
    let mut fs = new_fs(1024);
    for folder in ["/other", FOLDER] {
        fs.mkdir(folder, 1).expect("mkdir");
    }
    run(&mut fs, TreeRef::Live, base);
    let id = fs.branch_create(FOLDER, 2).expect("create").id;
    (fs, id)
}

fn conflicts(list: &[Conflict]) -> Vec<String> {
    let name = |reason| match reason {
        ConflictReason::BothChanged => "both changed",
        ConflictReason::NameTaken => "name taken",
        ConflictReason::FolderMoved => "folder moved",
        ConflictReason::FolderMissing => "folder missing",
        ConflictReason::FolderNotEmpty => "folder not empty",
        ConflictReason::OutsideScope => "outside scope",
        ConflictReason::ScopeMoved => "scope moved",
    };
    list.iter()
        .map(|conflict| format!("{}: {}", conflict.path, name(conflict.reason)))
        .collect()
}

/// Content of the folder without its own path.
fn content(fs: &Fs, on: TreeRef) -> Vec<String> {
    listing(&tree(fs, on, FOLDER))
        .into_iter()
        .filter_map(|line| line.strip_prefix("/work/").map(str::to_string))
        .filter(|line| !line.is_empty())
        .collect()
}

fn merge(fs: &mut Fs, id: u64) -> MergeOutcome {
    let reviewed = fs.branch_info(id).expect("info").generation;
    let outcome = fs.branch_merge(id, reviewed, 8).expect("merge");
    fs.fsck().expect("fsck");
    outcome
}

/// What a case is expected to end in. Paths of conflicts are absolute.
enum Expect<'a> {
    /// It merges right away into this content.
    Clean(&'a [&'a str]),
    /// The merge stops with these conflicts, and a refresh settles them giving this content.
    Settled(&'a [&'a str], &'a [&'a str]),
    /// Both stop, the merge with the first conflicts and the refresh with the second ones.
    Blocked(&'a [&'a str], &'a [&'a str]),
}
use Expect::{Blocked, Clean, Settled};

const fn blocked<'a>(conflicts: &'a [&'a str]) -> Expect<'a> {
    Blocked(conflicts, conflicts)
}

#[track_caller]
fn check(base: &str, branch: &str, live: &str, expect: &Expect<'_>) {
    let (mut fs, id) = start(base);
    run(&mut fs, TreeRef::Branch(id), branch);
    run(&mut fs, TreeRef::Live, live);
    let live_before = tree(&fs, TreeRef::Live, "/");
    let head_before = tree(&fs, TreeRef::Branch(id), FOLDER);

    let mut merging = Fs::mount(fs.device().clone()).expect("mount");
    match (merge(&mut merging, id), expect) {
        (MergeOutcome::Applied { settled, .. }, Clean(result)) => {
            assert_eq!(settled, []);
            assert_eq!(content(&merging, TreeRef::Live), *result, "after merging");
            // Undoing right away leaves no trace, not even in the metadata.
            let undone = merging.branch_undo(id, 9).expect("undo");
            assert!(matches!(undone, MergeOutcome::Applied { .. }), "{undone:?}");
            assert_eq!(tree(&merging, TreeRef::Live, "/"), live_before);
            merging.fsck().expect("fsck");
        }
        (MergeOutcome::Conflicts(found), Settled(expected, _) | Blocked(expected, _)) => {
            assert_eq!(conflicts(&found), *expected, "when merging");
            assert_eq!(tree(&merging, TreeRef::Live, "/"), live_before);
            assert_eq!(tree(&merging, TreeRef::Branch(id), FOLDER), head_before);
        }
        (outcome, _) => panic!("unexpected result of the merge: {outcome:?}"),
    }

    let outcome = fs.branch_refresh(id, 8).expect("refresh");
    fs.fsck().expect("fsck");
    assert_eq!(tree(&fs, TreeRef::Live, "/"), live_before);
    match (outcome, expect) {
        (MergeOutcome::Applied { settled, .. }, Clean(_) | Settled(..)) => {
            let (expected, result) = match expect {
                Settled(expected, result) => (*expected, *result),
                Clean(result) => (&[][..], *result),
                Blocked(..) => unreachable!(),
            };
            assert_eq!(conflicts(&settled), expected, "when refreshing");
            assert_eq!(
                content(&fs, TreeRef::Branch(id)),
                result,
                "after refreshing"
            );
            assert_eq!(
                tree(&fs, TreeRef::BranchBase(id), FOLDER),
                tree(&fs, TreeRef::Live, FOLDER)
            );
            // What was refreshed always merges, and into exactly what the branch showed.
            let head = tree(&fs, TreeRef::Branch(id), FOLDER);
            let merged = merge(&mut fs, id);
            assert!(matches!(merged, MergeOutcome::Applied { .. }), "{merged:?}");
            assert_eq!(tree(&fs, TreeRef::Live, FOLDER), head);
        }
        (MergeOutcome::Conflicts(found), Blocked(_, expected)) => {
            assert_eq!(conflicts(&found), *expected, "when refreshing");
            assert_eq!(tree(&fs, TreeRef::Branch(id), FOLDER), head_before);
        }
        (outcome, _) => panic!("unexpected result of the refresh: {outcome:?}"),
    }
}

#[test]
fn changes_to_different_files_are_combined() {
    let base = "write a 1; write b 1; mkdir d; write d/x 1; write d/y 1";
    let both = Clean(&[
        "a = 2", "b = 3", "c = 2", "d/", "d/x = 2", "d/y = 3", "e = 3",
    ]);
    check(
        base,
        "write a 2; write c 2; write d/x 2",
        "write b 3; write e 3; write d/y 3",
        &both,
    );
    // Deleting on one side and changing on the other.
    check(
        base,
        "rm a; rm d/x",
        "write b 3; rm d/y",
        &Clean(&["b = 3", "d/"]),
    );
    check(
        base,
        "",
        "write b 3",
        &Clean(&["a = 1", "b = 3", "d/", "d/x = 1", "d/y = 1"]),
    );
    check("", "write a 2", "", &Clean(&["a = 2"]));
}

#[test]
fn a_file_changed_on_both_sides_is_never_overwritten() {
    let changed = &["/work/a: both changed"];
    check(
        "write a 1",
        "write a 2",
        "write a 3",
        &Settled(changed, &["a = 2"]),
    );
    // The same with editors that replace the file, on either side or on both.
    check(
        "write a 1",
        "save a 2",
        "write a 3",
        &Settled(changed, &["a = 2"]),
    );
    check(
        "write a 1",
        "write a 2",
        "save a 3",
        &Settled(changed, &["a = 2"]),
    );
    check(
        "write a 1",
        "save a 2",
        "save a 3",
        &Settled(changed, &["a = 2"]),
    );
    // Equal content is still two different edits.
    check(
        "write a 1",
        "write a 2",
        "write a 2",
        &Settled(changed, &["a = 2"]),
    );
}

#[test]
fn deleting_what_the_other_side_changed_is_a_conflict() {
    let changed = &["/work/a: both changed"];
    check("write a 1", "rm a", "write a 3", &Settled(changed, &[]));
    check("write a 1", "rm a", "save a 3", &Settled(changed, &[]));
    check(
        "write a 1",
        "write a 2",
        "rm a",
        &Settled(changed, &["a = 2"]),
    );
    check(
        "write a 1",
        "save a 2",
        "rm a",
        &Settled(changed, &["a = 2"]),
    );
    // Deleting it on both sides is not.
    check("write a 1; write b 1", "rm a", "rm a", &Clean(&["b = 1"]));
}

#[test]
fn a_file_moved_on_one_side_keeps_the_newest_data() {
    let base = "write a 1";
    // The branch only gave it another name, so the edit made meanwhile must not be lost.
    check(
        base,
        "mv a b",
        "write a 3",
        &Settled(&["/work/b: both changed"], &["b = 3"]),
    );
    // The branch wrote it: its name and its data stay.
    check(
        base,
        "write a 2",
        "mv a c",
        &Settled(&["/work/a: both changed"], &["a = 2"]),
    );
    check(
        base,
        "mv a b; write b 2",
        "write a 3; mv a c",
        &Settled(&["/work/b: both changed"], &["b = 2"]),
    );
    check(
        base,
        "mv a b",
        "mv a c",
        &Settled(&["/work/b: both changed"], &["b = 1"]),
    );
    check(
        base,
        "mv a b",
        "rm a",
        &Settled(&["/work/b: both changed"], &["b = 1"]),
    );
    check(
        base,
        "rm a",
        "mv a c",
        &Settled(&["/work/a: both changed"], &[]),
    );
}

#[test]
fn two_new_files_with_the_same_name_are_a_conflict() {
    let taken = &["/work/a: name taken"];
    check("", "write a 2", "write a 3", &Settled(taken, &["a = 2"]));
    check(
        "write b 1",
        "mv b a",
        "write a 3",
        &Settled(taken, &["a = 1"]),
    );
    // The other file came from elsewhere in the folder and would have no name left.
    check(
        "write b 1",
        "write a 2",
        "mv b a",
        &Settled(taken, &["a = 2"]),
    );
    check(
        "mkdir d",
        "write d/a 2",
        "write d/a 3",
        &Settled(&["/work/d/a: name taken"], &["d/", "d/a = 2"]),
    );
}

#[test]
fn a_new_folder_never_replaces_or_absorbs_something_else() {
    let taken = blocked(&["/work/a: name taken"]);
    check("", "mkdir a", "mkdir a", &taken);
    check("", "mkdir a; write a/x 2", "write a 3", &taken);
    check("", "write a 2", "mkdir a; write a/x 3", &taken);
    check(
        "write a 1",
        "rm a; mkdir a",
        "save a 3",
        &blocked(&["/work/a: both changed"]),
    );
    // With the old file gone on both sides, the name is free.
    check("write a 1", "rm a; mkdir a", "rm a", &Clean(&["a/"]));
}

#[test]
fn changes_follow_a_folder_that_was_moved() {
    let base = "mkdir d; write d/x 1; write d/y 1; mkdir e";
    check(
        base,
        "write d/x 2; write d/new 2",
        "mv d e/d2",
        &Clean(&["e/", "e/d2/", "e/d2/new = 2", "e/d2/x = 2", "e/d2/y = 1"]),
    );
    check(
        base,
        "mv d e/d2; write e/d2/x 2",
        "write d/y 3; write d/new 3",
        &Clean(&["e/", "e/d2/", "e/d2/new = 3", "e/d2/x = 2", "e/d2/y = 3"]),
    );
    check(
        base,
        "mv d z",
        "mv d z",
        &Clean(&["e/", "z/", "z/x = 1", "z/y = 1"]),
    );
    check(
        base,
        "mv d z",
        "mv d e/d2",
        &blocked(&["/work/z: folder moved"]),
    );
}

#[test]
fn a_folder_is_only_deleted_if_nothing_new_is_in_it() {
    let base = "mkdir d; mkdir d/in; write d/in/x 1";
    let delete = "rm d/in/x; rmdir d/in; rmdir d";
    check(base, delete, "", &Clean(&[]));
    check(base, delete, delete, &Clean(&[]));
    check(base, delete, "rm d/in/x", &Clean(&[]));
    check(
        base,
        delete,
        "write d/in/y 3",
        &Settled(
            &["/work/d: folder not empty", "/work/d/in: folder not empty"],
            &["d/", "d/in/", "d/in/y = 3"],
        ),
    );
    check(
        base,
        delete,
        "write d/y 3",
        &Settled(&["/work/d: folder not empty"], &["d/", "d/y = 3"]),
    );
    check(
        base,
        delete,
        "mv d z",
        &Settled(&["/work/d: folder moved"], &["z/"]),
    );
    // The name of a folder that has to stay is not free.
    check(
        "mkdir d",
        "rmdir d; write d 2",
        "write d/y 3",
        &Blocked(&["/work/d: folder not empty"], &["/work/d: name taken"]),
    );
}

#[test]
fn a_folder_deleted_meanwhile_stops_changes_inside_it() {
    let base = "mkdir d; write d/x 1; write d/y 1";
    let delete = "rm d/x; rm d/y; rmdir d";
    check(
        base,
        "write d/new 2",
        delete,
        &blocked(&["/work/d: folder missing"]),
    );
    check(
        base,
        "mv d z",
        delete,
        &blocked(&["/work/z: folder missing"]),
    );
    // Deleting things in it is fine, and so is putting something else in its place.
    check(base, "rm d/x", delete, &Clean(&[]));
    check(
        base,
        "rm d/x; rm d/y; rmdir d; write d 2",
        delete,
        &Clean(&["d = 2"]),
    );
    check(
        base,
        "rm d/x; rm d/y; rmdir d; mkdir d; write d/z 2",
        delete,
        &Clean(&["d/", "d/z = 2"]),
    );
}

#[test]
fn a_changed_file_in_a_deleted_folder_can_be_saved_elsewhere() {
    let (mut fs, id) = start("mkdir d; write d/x 1");
    run(&mut fs, TreeRef::Branch(id), "write d/x 2");
    run(&mut fs, TreeRef::Live, "rm d/x; rmdir d");
    let MergeOutcome::Conflicts(found) = fs.branch_refresh(id, 8).expect("refresh") else {
        panic!("the folder is missing");
    };
    assert_eq!(conflicts(&found), ["/work/d/x: folder missing"]);

    run(&mut fs, TreeRef::Branch(id), "mv d/x x");
    let outcome = fs.branch_refresh(id, 8).expect("refresh");
    assert!(
        matches!(outcome, MergeOutcome::Applied { .. }),
        "{outcome:?}"
    );
    assert_eq!(content(&fs, TreeRef::Branch(id)), ["x = 2"]);
    fs.fsck().expect("fsck");
}

#[test]
fn moves_that_only_together_make_a_loop_are_a_conflict() {
    let (mut fs, id) = start("mkdir a; mkdir b");
    run(&mut fs, TreeRef::Branch(id), "mv a b/a");
    run(&mut fs, TreeRef::Live, "mv b a/b");
    let live = tree(&fs, TreeRef::Live, "/");
    let MergeOutcome::Conflicts(found) = merge(&mut fs, id) else {
        panic!("each folder would be inside the other");
    };
    assert!(
        found
            .iter()
            .all(|c| c.reason == ConflictReason::FolderMoved),
        "{found:?}"
    );
    assert_eq!(tree(&fs, TreeRef::Live, "/"), live);
}

#[test]
fn nothing_is_changed_in_a_folder_that_left_the_scope() {
    let base = "mkdir d; write d/x 1";
    let live = "mv d /other/d";
    let outside = blocked(&["/work/d: outside scope"]);
    check(base, "write d/x 2", live, &outside);
    check(base, "write d/new 2", live, &outside);
    check(base, "rm d/x", live, &outside);
    // A file that was taken out has to be saved under another name by whoever changed it.
    for (branch, path) in [("write a 2", "/work/a"), ("mv a b", "/work/b")] {
        let changed = &[&*format!("{path}: both changed")];
        let outside = &[&*format!("{path}: outside scope")];
        check(
            "write a 1",
            branch,
            "mv a /other/a",
            &Blocked(changed, outside),
        );
    }
    // What comes in from outside is part of the folder like anything else.
    check(
        "write /other/f 1; write a 1",
        "write a 2",
        "mv /other/f f",
        &Clean(&["a = 2", "f = 1"]),
    );

    // Even a metadata-only edit (write then truncate back to 0) must not mutate a file whose
    // folder the live tree moved outside the branch scope (including directly under `/`).
    for target in ["/other/d", "/d"] {
        let mut fs = new_fs(1024);
        for folder in ["/other", FOLDER, "/work/d"] {
            fs.mkdir(folder, 1).expect("mkdir");
        }
        fs.create_file("/work/d/empty", 1).expect("create");
        let id = fs.branch_create(FOLDER, 2).expect("create").id;
        let b = TreePath::new(TreeRef::Branch(id), "/work/d/empty");
        fs.write_at(b, 0, b"temp", 3).expect("write");
        fs.truncate(b, 0, 4).expect("truncate back to zero");
        fs.rename("/work/d", target, 5).expect("live move outside");

        let moved_file = format!("{target}/empty");
        let stat_before = fs.stat(moved_file.as_str()).expect("stat");
        for outcome in [
            merge(&mut fs, id),
            fs.branch_refresh(id, 8).expect("refresh"),
        ] {
            let MergeOutcome::Conflicts(found) = outcome else {
                panic!("metadata-only edit escaped into {target}: {outcome:?}");
            };
            assert_eq!(conflicts(&found), ["/work/d: outside scope"]);
        }
        assert_eq!(fs.stat(moved_file.as_str()).expect("stat"), stat_before);
        fs.fsck().expect("fsck");
    }
}

#[test]
fn a_branch_does_not_follow_its_own_folder() {
    for live in ["mv /work /elsewhere", "mv /work /elsewhere; mkdir /work"] {
        let (mut fs, id) = start("write a 1");
        run(&mut fs, TreeRef::Branch(id), "write a 2");
        run(&mut fs, TreeRef::Live, live);
        let before = tree(&fs, TreeRef::Live, "/");
        for outcome in [
            merge(&mut fs, id),
            fs.branch_refresh(id, 8).expect("refresh"),
        ] {
            let MergeOutcome::Conflicts(found) = outcome else {
                panic!("the folder is not where it was reviewed: {outcome:?}");
            };
            assert_eq!(conflicts(&found), ["/work: scope moved"]);
        }
        assert_eq!(tree(&fs, TreeRef::Live, "/"), before);
    }
}

#[test]
fn files_with_several_names_are_merged_as_one_file() {
    let base = "write a 1; ln a b; mkdir d";
    check(base, "write b 2", "", &Clean(&["a = 2", "b = 2", "d/"]));
    check(
        base,
        "ln a c",
        "write d/x 3",
        &Clean(&["a = 1", "b = 1", "c = 1", "d/", "d/x = 3"]),
    );
    check(
        base,
        "write a 2; rm b",
        "ln a c",
        &Settled(&["/work/a: both changed"], &["a = 2", "d/"]),
    );
    check(
        base,
        "mv b d/b",
        "write a 3",
        &Settled(&["/work/a: both changed"], &["a = 3", "d/", "d/b = 3"]),
    );

    // One of the names is outside, where the branch cannot see or change it.
    let shared = "write a 1; ln a /other/a";
    check(shared, "rm a", "", &Clean(&[]));
    check(
        shared,
        "rm a",
        "write a 3",
        &Settled(&["/work/a: both changed"], &[]),
    );
    check(
        shared,
        "mv a b",
        "write a 3",
        &Settled(&["/work/b: both changed"], &["b = 3"]),
    );
    check(
        "write a 1",
        "write a 2",
        "ln a /other/a",
        &Blocked(&["/work/a: both changed"], &["/work/a: outside scope"]),
    );
    // Giving up the shared file and writing another one is the way out of that.
    check(
        "write a 1",
        "save a 2",
        "ln a /other/a",
        &Settled(&["/work/a: both changed"], &["a = 2"]),
    );
}

#[test]
fn links_are_merged_like_files() {
    let (mut fs, id) = start("");
    let link = TreePath::new(TreeRef::Branch(id), "/work/link");
    fs.symlink(link, "a", 7).expect("symlink");
    run(&mut fs, TreeRef::Branch(id), "write a 2");
    let outcome = merge(&mut fs, id);
    assert!(
        matches!(outcome, MergeOutcome::Applied { .. }),
        "{outcome:?}"
    );
    assert_eq!(content(&fs, TreeRef::Live), ["a = 2", "link -> a"]);
    assert_eq!(
        fs.lstat("/work/link").expect("lstat").kind,
        FileKind::Symlink
    );
}

fn undo(base: &str, branch: &str, later: &str) -> (Fs, MergeOutcome) {
    let (mut fs, id) = start(base);
    run(&mut fs, TreeRef::Branch(id), branch);
    let merged = merge(&mut fs, id);
    assert!(matches!(merged, MergeOutcome::Applied { .. }), "{merged:?}");
    run(&mut fs, TreeRef::Live, later);
    let before = tree(&fs, TreeRef::Live, "/");
    let outcome = fs.branch_undo(id, 9).expect("undo");
    fs.fsck().expect("fsck");
    match &outcome {
        MergeOutcome::Applied { .. } => assert_eq!(fs.branch_ids(), []),
        _ => {
            assert_eq!(fs.branch_ids(), [id]);
            assert_eq!(tree(&fs, TreeRef::Live, "/"), before);
        }
    }
    (fs, outcome)
}

#[test]
fn undoing_a_merge_keeps_what_was_done_later() {
    let base = "write a 1; write b 1; mkdir d; write d/x 1; mkdir gone; write gone/x 1";
    let branch =
        "write a 2; rm b; mv d e; write e/new 2; rm gone/x; rmdir gone; mkdir f; write f/x 2";
    let (fs, outcome) = undo(
        base,
        branch,
        "write later 3; write e/later 3; write /other/later 3",
    );
    assert!(
        matches!(outcome, MergeOutcome::Applied { .. }),
        "{outcome:?}"
    );
    assert_eq!(
        content(&fs, TreeRef::Live),
        [
            "a = 1",
            "b = 1",
            "d/",
            "d/later = 3",
            "d/x = 1",
            "gone/",
            "gone/x = 1",
            "later = 3",
        ]
    );
    assert_eq!(fs.read_all("/other/later").as_deref(), Ok(&b"3"[..]));
}

#[test]
fn undoing_a_merge_never_loses_a_later_edit() {
    let base = "write a 1; write b 1";
    let branch = "write a 2; rm b; mkdir f; write f/x 2";
    for (later, expected) in [
        ("write a 3", "/work/a: both changed"),
        ("mv a c", "/work/a: both changed"),
        ("write b 3", "/work/b: name taken"),
        ("write f/later 3", "/work/f: folder not empty"),
        ("write f/x 3", "/work/f/x: both changed"),
    ] {
        let (_, outcome) = undo(base, branch, later);
        let MergeOutcome::Conflicts(found) = outcome else {
            panic!("{later}: {outcome:?}");
        };
        assert_eq!(conflicts(&found), [expected], "{later}");
    }
}

#[test]
fn undoing_twice_or_before_merging_is_refused() {
    let (mut fs, id) = start("write a 1");
    run(&mut fs, TreeRef::Branch(id), "write a 2");
    assert_eq!(fs.branch_undo(id, 8), Err(Error::InvalidArg));
    merge(&mut fs, id);
    fs.branch_undo(id, 9).expect("undo");
    assert_eq!(fs.branch_undo(id, 9), Err(Error::NotFound));
}

#[test]
fn several_branches_are_merged_and_undone_independently() {
    let (mut fs, first) = start("write a 1; write b 1; write c 1");
    let second = fs.branch_create(FOLDER, 2).expect("create").id;
    let third = fs.branch_create(FOLDER, 2).expect("create").id;
    run(&mut fs, TreeRef::Branch(first), "write a 2");
    run(&mut fs, TreeRef::Branch(second), "write b 2");
    run(&mut fs, TreeRef::Branch(third), "write a 3; write c 3");

    for id in [first, second] {
        let outcome = merge(&mut fs, id);
        assert!(
            matches!(outcome, MergeOutcome::Applied { .. }),
            "{outcome:?}"
        );
    }
    let MergeOutcome::Conflicts(found) = merge(&mut fs, third) else {
        panic!("the first branch changed the same file");
    };
    assert_eq!(conflicts(&found), ["/work/a: both changed"]);

    let undone = fs.branch_undo(first, 9).expect("undo");
    assert!(matches!(undone, MergeOutcome::Applied { .. }), "{undone:?}");
    assert_eq!(content(&fs, TreeRef::Live), ["a = 1", "b = 2", "c = 1"]);

    // The file is back to exactly what the third branch started from.
    let outcome = merge(&mut fs, third);
    assert!(
        matches!(outcome, MergeOutcome::Applied { .. }),
        "{outcome:?}"
    );
    assert_eq!(content(&fs, TreeRef::Live), ["a = 3", "b = 2", "c = 3"]);
    fs.fsck().expect("fsck");
}
