// SPDX-License-Identifier: Apache-2.0
//! A branch gives access to one folder and to nothing else, however the path is written.

use rustic_rusticfs::{Error, MergeOutcome, TreePath, TreeRef};

use crate::view::{Fs, listing, new_fs, tree};

struct Setup {
    fs: Fs,
    id: u64,
}

/// `/home/work` is the folder of the branch; everything else is off limits.
fn setup() -> Setup {
    let mut fs = new_fs(1024);
    for folder in ["/home", "/home/work", "/home/work/sub", "/secret"] {
        fs.mkdir(folder, 1).expect("mkdir");
    }
    for file in ["/top", "/home/near", "/home/work/mine", "/secret/key"] {
        fs.create_file(file, 1).expect("create");
        fs.write_at(file, 0, file.as_bytes(), 1).expect("write");
    }
    let id = fs.branch_create("/home/work", 2).expect("create").id;
    Setup { fs, id }
}

impl Setup {
    fn at<'p>(&self, path: &'p str) -> TreePath<'p> {
        TreePath::new(TreeRef::Branch(self.id), path)
    }
}

#[test]
fn nothing_outside_the_folder_can_be_told_apart() {
    let s = setup();
    for tree in [TreeRef::Branch(s.id), TreeRef::BranchBase(s.id)] {
        for path in [
            "/",
            "/home",
            "/home/near",
            "/top",
            "/secret",
            "/secret/key",
            "/secret/key/below",
            "/nothing",
            "/nothing/below",
            "/home/nothing",
        ] {
            let at = TreePath::new(tree, path);
            assert_eq!(s.fs.stat(at), Err(Error::OutsideBranch), "{path}");
            assert_eq!(s.fs.lstat(at), Err(Error::OutsideBranch), "{path}");
            assert_eq!(s.fs.readdir(at), Err(Error::OutsideBranch), "{path}");
            assert_eq!(s.fs.read_all(at), Err(Error::OutsideBranch), "{path}");
            assert_eq!(s.fs.readlink(at), Err(Error::OutsideBranch), "{path}");
        }
        // Inside the folder errors are the ordinary ones.
        let missing = TreePath::new(tree, "/home/work/nothing");
        assert_eq!(s.fs.stat(missing), Err(Error::NotFound));
        s.fs.stat(TreePath::new(tree, "/home/work"))
            .expect("folder");
    }
}

#[test]
fn nothing_outside_the_folder_can_be_changed() {
    let mut s = setup();
    let before = tree(&s.fs, TreeRef::Live, "/");
    let used = s.fs.stats();
    for path in ["/new", "/home/new", "/secret/new", "/nothing/new"] {
        let at = s.at(path);
        assert_eq!(s.fs.create_file(at, 3), Err(Error::OutsideBranch), "{path}");
        assert_eq!(s.fs.mkdir(at, 3), Err(Error::OutsideBranch), "{path}");
        assert_eq!(
            s.fs.symlink(at, "x", 3),
            Err(Error::OutsideBranch),
            "{path}"
        );
        let mine = s.at("/home/work/mine");
        assert_eq!(
            s.fs.rename(mine, path, 3),
            Err(Error::OutsideBranch),
            "{path}"
        );
        assert_eq!(
            s.fs.hardlink(mine, path, 3),
            Err(Error::OutsideBranch),
            "{path}"
        );
    }
    for path in ["/top", "/home/near", "/secret/key", "/nothing"] {
        let at = s.at(path);
        assert_eq!(
            s.fs.write_at(at, 0, b"x", 3),
            Err(Error::OutsideBranch),
            "{path}"
        );
        assert_eq!(s.fs.truncate(at, 0, 3), Err(Error::OutsideBranch), "{path}");
        assert_eq!(s.fs.unlink(at, 3), Err(Error::OutsideBranch), "{path}");
        let inside = "/home/work/stolen";
        assert_eq!(
            s.fs.rename(at, inside, 3),
            Err(Error::OutsideBranch),
            "{path}"
        );
        assert_eq!(
            s.fs.hardlink(at, inside, 3),
            Err(Error::OutsideBranch),
            "{path}"
        );
    }
    // Not even the folder itself, which hangs from one that is out of reach.
    let folder = s.at("/home/work");
    assert_eq!(s.fs.rmdir(folder, 3), Err(Error::OutsideBranch));
    assert_eq!(
        s.fs.rename(folder, "/home/work/sub/x", 3),
        Err(Error::OutsideBranch)
    );
    let sub = s.at("/home/work/sub");
    assert_eq!(s.fs.rename(sub, "/home/work", 3), Err(Error::OutsideBranch));

    assert_eq!(s.fs.stats(), used);
    assert_eq!(tree(&s.fs, TreeRef::Live, "/"), before);
}

#[test]
fn links_do_not_lead_out_of_the_folder() {
    let mut s = setup();
    let targets = [
        "/secret/key",
        "/secret",
        "../../secret/key",
        "../near",
        "../../../../../secret/key",
        "/home/work/../../secret/key",
        "/nothing",
        "/",
        "..",
    ];
    for target in targets {
        let link = s.at("/home/work/link");
        s.fs.symlink(link, target, 3).expect("symlink");
        // The link itself is an ordinary object of the folder.
        assert_eq!(s.fs.readlink(link).as_deref(), Ok(target));
        assert_eq!(s.fs.stat(link), Err(Error::OutsideBranch), "{target}");
        assert_eq!(s.fs.read_all(link), Err(Error::OutsideBranch), "{target}");
        assert_eq!(
            s.fs.write_at(link, 0, b"x", 3),
            Err(Error::OutsideBranch),
            "{target}"
        );
        assert_eq!(
            s.fs.truncate(link, 0, 3),
            Err(Error::OutsideBranch),
            "{target}"
        );
        let through = s.at("/home/work/link/key");
        assert_eq!(
            s.fs.create_file(through, 3),
            Err(Error::OutsideBranch),
            "{target}"
        );
        assert_eq!(
            s.fs.unlink(through, 3),
            Err(Error::OutsideBranch),
            "{target}"
        );
        s.fs.unlink(link, 3).expect("unlink");
    }

    // Moving a link changes where a relative target leads.
    let link = s.at("/home/work/sub/link");
    s.fs.symlink(link, "../mine", 3).expect("symlink");
    assert_eq!(s.fs.read_all(link).as_deref(), Ok(&b"/home/work/mine"[..]));
    s.fs.rename(link, "/home/work/link", 3).expect("rename");
    assert_eq!(
        s.fs.read_all(s.at("/home/work/link")),
        Err(Error::OutsideBranch)
    );

    // Leaving the folder on the way back into it is fine: nothing else is revealed.
    for target in ["/home/work/mine", "../work/mine", "../../home/work/mine"] {
        let link = s.at("/home/work/back");
        s.fs.symlink(link, target, 3).expect("symlink");
        assert_eq!(
            s.fs.read_all(link).as_deref(),
            Ok(&b"/home/work/mine"[..]),
            "{target}"
        );
        s.fs.unlink(link, 3).expect("unlink");
    }
}

#[test]
fn a_file_shared_with_the_outside_cannot_be_written_through_the_branch() {
    let mut fs = new_fs(1024);
    for folder in ["/work", "/other"] {
        fs.mkdir(folder, 1).expect("mkdir");
    }
    fs.create_file("/work/shared", 1).expect("create");
    fs.write_at("/work/shared", 0, b"old", 1).expect("write");
    fs.hardlink("/work/shared", "/other/shared", 1)
        .expect("link");
    fs.create_file("/work/twin", 1).expect("create");
    fs.write_at("/work/twin", 0, b"old", 1).expect("write");
    fs.hardlink("/work/twin", "/work/twin2", 1).expect("link");
    let id = fs.branch_create("/work", 2).expect("create").id;
    let at = |path: &'static str| TreePath::new(TreeRef::Branch(id), path);

    assert_eq!(
        fs.write_at(at("/work/shared"), 0, b"new", 3),
        Err(Error::OutsideBranch)
    );
    assert_eq!(
        fs.truncate(at("/work/shared"), 0, 3),
        Err(Error::OutsideBranch)
    );
    fs.write_at(at("/work/twin"), 0, b"new", 3)
        .expect("both names are inside");

    // Its name inside the folder is still the branch's to move or delete.
    fs.rename(at("/work/shared"), "/work/moved", 3)
        .expect("rename");
    let reviewed = fs.branch_info(id).expect("info").generation;
    let outcome = fs.branch_merge(id, reviewed, 4).expect("merge");
    assert!(
        matches!(outcome, MergeOutcome::Applied { .. }),
        "{outcome:?}"
    );
    assert_eq!(
        listing(&tree(&fs, TreeRef::Live, "/")),
        [
            "/",
            "/other/",
            "/other/shared = old",
            "/work/",
            "/work/moved = old",
            "/work/twin = new",
            "/work/twin2 = new",
        ]
    );
    fs.fsck().expect("fsck");
}
