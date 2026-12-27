// SPDX-License-Identifier: Apache-2.0
//! Integration tests for `/missions/<id>/…` branch routing, full step-by-step resolved-path
//! confinement across all operations, and branch wire codecs.

use rustic_rusticfs::{
    BranchInfo, BranchState, BranchUsage, Change, ChangeKind, Conflict, ConflictReason, FileKind,
    MemoryBlockDevice, MergeOutcome, RusticFs, Version,
};
use rustic_vfs::{
    BranchStatus, CapabilityRoot, ClientId, MISSIONS_ROOT_INO, OpenFlags, RequestPayload,
    RusticFsBackend, SeekFrom, TmpFs, Vfs, VfsError, VfsRequest, VfsRights, WireError,
    decode_branch_changes, decode_branch_info, decode_branch_list, decode_branch_status,
    decode_merge_outcome, encode_branch_changes, encode_branch_info, encode_branch_list,
    encode_branch_status, encode_merge_outcome,
};

const ROOT: ClientId = ClientId(1);
const SANDBOX: ClientId = ClientId(2);
const MISSION_AGENT: ClientId = ClientId(3);
const READER: ClientId = ClientId(4);

fn write_file(vfs: &mut Vfs, client: ClientId, path: &str, data: &[u8], tick: u64) {
    let fd = vfs
        .open_at_tick(
            client,
            path,
            OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE,
            tick,
        )
        .expect("open for write");
    assert_eq!(vfs.write(client, fd, data, tick).unwrap(), data.len());
    vfs.close(client, fd).unwrap();
}

fn read_all(vfs: &mut Vfs, client: ClientId, path: &str) -> Result<Vec<u8>, VfsError> {
    let fd = vfs.open(client, path, OpenFlags::READ)?;
    let mut out = Vec::new();
    let mut chunk = [0u8; 256];
    loop {
        let n = vfs.read(client, fd, &mut chunk)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
    }
    vfs.close(client, fd)?;
    Ok(out)
}

fn setup_test_vfs() -> Vfs {
    let mut vfs = Vfs::new();
    let dev = MemoryBlockDevice::new(1024);
    let fs = RusticFs::format(dev, 1024).expect("format rusticfs");
    vfs.mount("/", Box::new(RusticFsBackend::new(fs))).unwrap();
    vfs.mount("/tmp", Box::new(TmpFs::new(64 * 1024))).unwrap();
    vfs.register_client(ROOT, CapabilityRoot::new("/", VfsRights::ALL).unwrap())
        .unwrap();

    // Populate live tree with `/work`, `/work/sub`, `/secret`, `/etc`, and unlocked `/vault`.
    vfs.mkdir(ROOT, "/work", 1).unwrap();
    vfs.mkdir(ROOT, "/work/sub", 1).unwrap();
    vfs.mkdir(ROOT, "/secret", 1).unwrap();
    vfs.mkdir(ROOT, "/secret/nested", 1).unwrap();
    vfs.mkdir(ROOT, "/etc", 1).unwrap();
    write_file(&mut vfs, ROOT, "/work/hello.txt", b"live-hello", 2);
    write_file(&mut vfs, ROOT, "/work/sub/item.txt", b"live-item", 2);
    write_file(&mut vfs, ROOT, "/secret/key.txt", b"TOP-SECRET", 2);
    write_file(&mut vfs, ROOT, "/etc/passwd", b"root:x:0:0", 2);

    vfs.vault_unlock(ROOT, "vault-pass-123", 3).unwrap();
    write_file(&mut vfs, ROOT, "/vault/secret.txt", b"VAULT-KEY", 4);

    vfs.register_client(
        SANDBOX,
        CapabilityRoot::new(
            "/work",
            VfsRights::READ | VfsRights::WRITE | VfsRights::CREATE | VfsRights::DELETE,
        )
        .unwrap(),
    )
    .unwrap();
    vfs.register_client(
        READER,
        CapabilityRoot::new("/", VfsRights::READ | VfsRights::SNAPSHOT).unwrap(),
    )
    .unwrap();
    vfs
}

#[test]
fn missions_routing_isolation_readdir_stat_generation_and_lifecycle() {
    let mut vfs = setup_test_vfs();

    // Mounting over reserved `/missions` namespace is rejected.
    assert_eq!(
        vfs.mount("/missions", Box::new(TmpFs::new(4096))),
        Err(VfsError::InvalidArg)
    );
    assert_eq!(
        vfs.mount("/missions/sub", Box::new(TmpFs::new(4096))),
        Err(VfsError::InvalidArg)
    );

    // Initially `/missions` exists as virtual dir with 0 branches.
    let mstat = vfs.stat(ROOT, "/missions").unwrap();
    assert_eq!(mstat.ino, MISSIONS_ROOT_INO);
    assert_eq!(mstat.kind, FileKind::Directory);
    assert_eq!(mstat.links, 2);
    assert!(vfs.readdir(ROOT, "/missions").unwrap().is_empty());

    // Direct mutations in `/missions` are rejected; unknown or non-canonical IDs return NotFound.
    assert_eq!(
        vfs.mkdir(ROOT, "/missions", 5),
        Err(VfsError::AlreadyExists)
    );
    assert_eq!(vfs.mkdir(ROOT, "/missions/foo", 5), Err(VfsError::ReadOnly));
    assert_eq!(
        vfs.open(ROOT, "/missions/foo", OpenFlags::WRITE | OpenFlags::CREATE),
        Err(VfsError::ReadOnly)
    );
    assert_eq!(vfs.stat(ROOT, "/missions/999"), Err(VfsError::NotFound));
    assert_eq!(vfs.stat(ROOT, "/missions/01"), Err(VfsError::NotFound));
    assert_eq!(vfs.stat(ROOT, "/missions/abc"), Err(VfsError::NotFound));
    assert_eq!(vfs.rmdir(ROOT, "/missions", 5), Err(VfsError::ReadOnly));

    // Branch creation on non-root mounts is unsupported.
    assert_eq!(
        vfs.branch_create(ROOT, "/tmp", 10),
        Err(VfsError::Unsupported)
    );
    assert_eq!(
        vfs.branch_create(ROOT, "/vault", 10),
        Err(VfsError::Unsupported)
    );
    assert_eq!(
        vfs.branch_create(ROOT, "/missions", 10),
        Err(VfsError::Unsupported)
    );

    // Create branch scoped to `/work` and register an agent confined to `/missions/<id>`.
    let info = vfs.branch_create(ROOT, "/work", 10).unwrap();
    let id = info.id;
    assert_eq!(info.scope, "/work");
    assert_eq!(info.state, BranchState::Open);
    let base_mission = format!("/missions/{id}");

    vfs.register_client(
        MISSION_AGENT,
        CapabilityRoot::new(
            &base_mission,
            VfsRights::READ | VfsRights::WRITE | VfsRights::CREATE | VfsRights::DELETE,
        )
        .unwrap(),
    )
    .unwrap();

    // `stat("/missions")` and `readdir("/missions")` expose the active branch.
    assert_eq!(vfs.stat(ROOT, "/missions").unwrap().links, 3);
    let mlist = vfs.readdir(ROOT, "/missions").unwrap();
    assert_eq!(mlist.len(), 1);
    assert_eq!(mlist[0].name, id.to_string());
    assert_eq!(mlist[0].kind, FileKind::Directory);

    // Mission agent sees `/work` as its root, reads `hello.txt`, cannot see `/vault` or `/etc`.
    assert_eq!(
        read_all(
            &mut vfs,
            MISSION_AGENT,
            &format!("{base_mission}/hello.txt")
        )
        .unwrap(),
        b"live-hello"
    );
    assert_eq!(
        vfs.stat(MISSION_AGENT, "/vault/secret.txt"),
        Err(VfsError::Denied)
    );
    assert_eq!(
        vfs.stat(MISSION_AGENT, "/etc/passwd"),
        Err(VfsError::Denied)
    );
    assert_eq!(vfs.stat(MISSION_AGENT, "/missions"), Err(VfsError::Denied));
    // Even accessing `/missions/<id>/vault/secret.txt` stays inside branch `/work` (NotFound, never `/vault`).
    assert_eq!(
        vfs.stat(ROOT, &format!("{base_mission}/vault/secret.txt")),
        Err(VfsError::NotFound)
    );

    // Record generation before mutation to verify `Stat.generation` advances on writes.
    let gen_before = vfs
        .stat(MISSION_AGENT, &format!("{base_mission}/hello.txt"))
        .unwrap()
        .generation;
    assert!(gen_before > 0);

    // Mutate inside `/missions/<id>`: write, mkdir, create, rename, unlink, truncate.
    write_file(
        &mut vfs,
        MISSION_AGENT,
        &format!("{base_mission}/hello.txt"),
        b"branch-updated-hello",
        11,
    );
    let gen_after = vfs
        .stat(MISSION_AGENT, &format!("{base_mission}/hello.txt"))
        .unwrap()
        .generation;
    assert!(gen_after > gen_before);

    vfs.mkdir(MISSION_AGENT, &format!("{base_mission}/added_dir"), 12)
        .unwrap();
    write_file(
        &mut vfs,
        MISSION_AGENT,
        &format!("{base_mission}/added_dir/draft.txt"),
        b"draft-12345",
        13,
    );
    vfs.truncate(
        MISSION_AGENT,
        &format!("{base_mission}/added_dir/draft.txt"),
        5,
        14,
    )
    .unwrap();
    assert_eq!(
        read_all(
            &mut vfs,
            MISSION_AGENT,
            &format!("{base_mission}/added_dir/draft.txt")
        )
        .unwrap(),
        b"draft"
    );
    vfs.rename(
        MISSION_AGENT,
        &format!("{base_mission}/added_dir/draft.txt"),
        &format!("{base_mission}/added_dir/final.txt"),
        15,
    )
    .unwrap();
    vfs.unlink(MISSION_AGENT, &format!("{base_mission}/sub/item.txt"), 16)
        .unwrap();
    vfs.rmdir(MISSION_AGENT, &format!("{base_mission}/sub"), 17)
        .unwrap();

    // Live tree `/work` is 100% untouched before merge!
    assert_eq!(
        read_all(&mut vfs, ROOT, "/work/hello.txt").unwrap(),
        b"live-hello"
    );
    assert_eq!(
        read_all(&mut vfs, ROOT, "/work/sub/item.txt").unwrap(),
        b"live-item"
    );
    assert_eq!(vfs.stat(ROOT, "/work/added_dir"), Err(VfsError::NotFound));
    assert_eq!(
        vfs.stat(ROOT, "/work/hello.txt").unwrap().generation,
        gen_before
    );

    // Readdir inside `/missions/<id>` reflects branch state only.
    let branch_entries = vfs.readdir(MISSION_AGENT, &base_mission).unwrap();
    let names: Vec<&str> = branch_entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["added_dir", "hello.txt"]);

    // Seek + Read + Fsync work on branch file descriptors.
    let fd = vfs
        .open(
            MISSION_AGENT,
            &format!("{base_mission}/hello.txt"),
            OpenFlags::READ,
        )
        .unwrap();
    assert_eq!(vfs.seek(MISSION_AGENT, fd, SeekFrom::End(-5)).unwrap(), 15);
    let mut tail = [0u8; 5];
    assert_eq!(vfs.read(MISSION_AGENT, fd, &mut tail).unwrap(), 5);
    assert_eq!(&tail, b"hello");
    vfs.fsync(MISSION_AGENT, fd).unwrap();
    vfs.close(MISSION_AGENT, fd).unwrap();

    // Seal branch -> reads still work, writes (open or already-open fd) fail with ReadOnly.
    let open_wfd = vfs
        .open(
            MISSION_AGENT,
            &format!("{base_mission}/hello.txt"),
            OpenFlags::WRITE,
        )
        .unwrap();
    let sealed_gen = vfs.branch_seal(ROOT, id).unwrap();
    assert_eq!(
        vfs.open(
            MISSION_AGENT,
            &format!("{base_mission}/hello.txt"),
            OpenFlags::WRITE
        ),
        Err(VfsError::ReadOnly)
    );
    assert_eq!(
        vfs.write(MISSION_AGENT, open_wfd, b"blocked", 18),
        Err(VfsError::ReadOnly)
    );
    vfs.close(MISSION_AGENT, open_wfd).unwrap();
    assert_eq!(
        read_all(
            &mut vfs,
            MISSION_AGENT,
            &format!("{base_mission}/hello.txt")
        )
        .unwrap(),
        b"branch-updated-hello"
    );

    // Merge branch into live tree -> live tree atomically receives all changes!
    let outcome = vfs.branch_merge(ROOT, id, sealed_gen, 20).unwrap();
    assert!(matches!(outcome, MergeOutcome::Applied { .. }));
    assert_eq!(
        read_all(&mut vfs, ROOT, "/work/hello.txt").unwrap(),
        b"branch-updated-hello"
    );
    assert_eq!(
        read_all(&mut vfs, ROOT, "/work/added_dir/final.txt").unwrap(),
        b"draft"
    );
    assert_eq!(vfs.stat(ROOT, "/work/sub"), Err(VfsError::NotFound));

    // Drop merged branch -> disappears from `/missions`.
    vfs.branch_drop(ROOT, id).unwrap();
    assert!(vfs.readdir(ROOT, "/missions").unwrap().is_empty());
    assert_eq!(vfs.stat(ROOT, &base_mission), Err(VfsError::NotFound));
}

#[test]
fn confinement_class1_symlink_escapes_final_and_intermediate_on_live_and_branch() {
    let mut vfs = setup_test_vfs();

    // Root plants escaping symlinks INSIDE `/work`:
    //   1. final absolute symlink -> `/vault/secret.txt`
    //   2. final relative symlink -> `../secret/key.txt` and `../../etc/passwd`
    //   3. intermediate dir symlink -> `/secret`, `/vault`, `../secret`, `../../etc`
    //   4. valid internal dir symlink -> `/work/sub`
    //   5. symlink loop `loop_a -> loop_b -> loop_a` and dir loop `dloop -> dloop`
    //   6. upward internal symlink `/work/sub/up -> /work` (for relative symlink creation bypass test)
    vfs.symlink(ROOT, "/work/sym_vault", "/vault/secret.txt", 10)
        .unwrap();
    vfs.symlink(ROOT, "/work/sym_rel", "../secret/key.txt", 10)
        .unwrap();
    vfs.symlink(ROOT, "/work/sub/sym_rel2", "../../etc/passwd", 10)
        .unwrap();
    vfs.symlink(ROOT, "/work/dir_secret", "/secret", 10)
        .unwrap();
    vfs.symlink(ROOT, "/work/dir_vault", "/vault", 10).unwrap();
    vfs.symlink(ROOT, "/work/dir_rel", "../secret", 10).unwrap();
    vfs.symlink(ROOT, "/work/sub/dir_rel2", "../../etc", 10)
        .unwrap();
    vfs.symlink(ROOT, "/work/dangling_esc", "/secret/new.txt", 10)
        .unwrap();
    vfs.symlink(ROOT, "/work/good_dir", "/work/sub", 10)
        .unwrap();
    vfs.symlink(ROOT, "/work/sub/up", "/work", 10).unwrap();
    vfs.symlink(ROOT, "/work/loop_a", "loop_b", 10).unwrap();
    vfs.symlink(ROOT, "/work/loop_b", "loop_a", 10).unwrap();
    vfs.symlink(ROOT, "/work/dloop", "dloop", 10).unwrap();

    // Branch `/work` AFTER planting those symlinks so branch inherits all of them!
    let branch_id = vfs.branch_create(ROOT, "/work", 11).unwrap().id;
    let m = format!("/missions/{branch_id}");
    vfs.register_client(
        MISSION_AGENT,
        CapabilityRoot::new(
            &m,
            VfsRights::READ | VfsRights::WRITE | VfsRights::CREATE | VfsRights::DELETE,
        )
        .unwrap(),
    )
    .unwrap();

    // Helper: test final & intermediate symlink escape on live SANDBOX, MISSION_AGENT, and ROOT via `/missions/<id>`.
    for (client, base) in [
        (SANDBOX, String::from("/work")),
        (MISSION_AGENT, m.clone()),
        (ROOT, m.clone()),
    ] {
        // 1. Final escaping symlinks denied on all following ops.
        for link in ["sym_vault", "sym_rel", "sub/sym_rel2"] {
            let p = format!("{base}/{link}");
            assert_eq!(vfs.stat(client, &p), Err(VfsError::Denied), "{p}");
            assert_eq!(
                vfs.open(client, &p, OpenFlags::READ),
                Err(VfsError::Denied),
                "{p}"
            );
            assert_eq!(
                vfs.open(client, &p, OpenFlags::WRITE),
                Err(VfsError::Denied),
                "{p}"
            );
            assert_eq!(
                vfs.truncate(client, &p, 0, 20),
                Err(VfsError::Denied),
                "{p}"
            );
            // Preserves lstat/readlink semantics on the symlink itself (parent IS confined!).
            assert_eq!(vfs.lstat(client, &p).unwrap().kind, FileKind::Symlink);
            assert!(!vfs.readlink(client, &p).unwrap().is_empty());
        }

        // Dangling escaping symlink denied on `open(..., CREATE)` (cannot create file outside scope!).
        let dangling = format!("{base}/dangling_esc");
        assert_eq!(
            vfs.open(client, &dangling, OpenFlags::WRITE | OpenFlags::CREATE),
            Err(VfsError::Denied)
        );
        // `CREATE | EXCLUSIVE` sees symlink entry without following -> AlreadyExists.
        assert_eq!(
            vfs.open(
                client,
                &dangling,
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUSIVE
            ),
            Err(VfsError::AlreadyExists)
        );

        // 2. Intermediate escaping directory symlinks denied on EVERY VFS operation!
        for (dir, target_file) in [
            ("dir_secret", "key.txt"),
            ("dir_vault", "secret.txt"),
            ("dir_rel", "key.txt"),
            ("sub/dir_rel2", "passwd"),
        ] {
            let child = format!("{base}/{dir}/{target_file}");
            let created = format!("{base}/{dir}/pwned.txt");
            let newdir = format!("{base}/{dir}/pwn_dir");
            assert_eq!(
                vfs.stat(client, &child),
                Err(VfsError::Denied),
                "stat {child}"
            );
            assert_eq!(
                vfs.lstat(client, &child),
                Err(VfsError::Denied),
                "lstat {child}"
            );
            assert_eq!(
                vfs.readlink(client, &child),
                Err(VfsError::Denied),
                "readlink {child}"
            );
            assert_eq!(
                vfs.readdir(client, &format!("{base}/{dir}")),
                Err(VfsError::Denied),
                "readdir {dir}"
            );
            assert_eq!(
                vfs.open(client, &child, OpenFlags::READ),
                Err(VfsError::Denied),
                "open read {child}"
            );
            assert_eq!(
                vfs.open(client, &created, OpenFlags::WRITE | OpenFlags::CREATE),
                Err(VfsError::Denied),
                "open create {created}"
            );
            assert_eq!(
                vfs.truncate(client, &child, 0, 21),
                Err(VfsError::Denied),
                "truncate {child}"
            );
            assert_eq!(
                vfs.mkdir(client, &newdir, 21),
                Err(VfsError::Denied),
                "mkdir {newdir}"
            );
            assert_eq!(
                vfs.rmdir(client, &format!("{base}/{dir}/nested"), 21),
                Err(VfsError::Denied),
                "rmdir {dir}"
            );
            assert_eq!(
                vfs.unlink(client, &child, 21),
                Err(VfsError::Denied),
                "unlink {child}"
            );
            assert_eq!(
                vfs.symlink(client, &created, "x", 21),
                Err(VfsError::Denied),
                "symlink {created}"
            );
        }

        // 3. Valid internal intermediate symlink resolves properly inside scope!
        let via_good = format!("{base}/good_dir/item.txt");
        assert_eq!(read_all(&mut vfs, client, &via_good).unwrap(), b"live-item");

        // 4. Symlink loops return `VfsError::Loop`.
        assert_eq!(
            vfs.stat(client, &format!("{base}/loop_a")),
            Err(VfsError::Loop)
        );
        assert_eq!(
            vfs.stat(client, &format!("{base}/dloop/any")),
            Err(VfsError::Loop)
        );
    }

    // 5. Symlink creation via intermediate symlinked parent `/work/sub/up -> /work` must
    // validate relative target against REAL resolved parent `/work`, blocking `../secret/key.txt`.
    assert_eq!(
        vfs.symlink(SANDBOX, "/work/sub/up/sneaky", "../secret/key.txt", 25),
        Err(VfsError::Denied)
    );
    assert_eq!(
        vfs.symlink(
            MISSION_AGENT,
            &format!("{m}/sub/up/sneaky"),
            "../secret/key.txt",
            25
        ),
        Err(VfsError::Denied)
    );

    // 6. Unlinking an escaping symlink itself (NOT following it) succeeds inside scope
    // and leaves `/secret/key.txt` completely untouched!
    vfs.unlink(SANDBOX, "/work/sym_rel", 26).unwrap();
    assert_eq!(vfs.lstat(SANDBOX, "/work/sym_rel"), Err(VfsError::NotFound));
    assert_eq!(
        read_all(&mut vfs, ROOT, "/secret/key.txt").unwrap(),
        b"TOP-SECRET"
    );

    // 7. TOCTOU protection on open handle: if root swaps `/work/hello.txt` for an escaping
    // symlink while SANDBOX holds an open fd, subsequent `read`/`write` is Denied!
    let fd = vfs
        .open(
            SANDBOX,
            "/work/hello.txt",
            OpenFlags::READ | OpenFlags::WRITE,
        )
        .unwrap();
    vfs.unlink(ROOT, "/work/hello.txt", 30).unwrap();
    vfs.symlink(ROOT, "/work/hello.txt", "/secret/key.txt", 31)
        .unwrap();
    let mut buf = [0u8; 16];
    assert_eq!(vfs.read(SANDBOX, fd, &mut buf), Err(VfsError::Denied));
    assert_eq!(vfs.write(SANDBOX, fd, b"pwn", 32), Err(VfsError::Denied));
    vfs.close(SANDBOX, fd).unwrap();
    assert_eq!(
        read_all(&mut vfs, ROOT, "/secret/key.txt").unwrap(),
        b"TOP-SECRET"
    );
}

#[test]
fn confinement_class2_and_class3_rename_and_hardlink_escapes_blocked() {
    let mut vfs = setup_test_vfs();

    // Plant intermediate dir symlink `/work/dir_secret -> /secret` and a hardlinked file
    // `/work/shared_out.txt` shared with `/secret/shared_out.txt` BEFORE branching.
    vfs.symlink(ROOT, "/work/dir_secret", "/secret", 10)
        .unwrap();
    write_file(&mut vfs, ROOT, "/work/shared_out.txt", b"shared-orig", 10);
    vfs.hardlink(ROOT, "/work/shared_out.txt", "/secret/shared_out.txt", 10)
        .unwrap();

    // Create two branches (b1 on `/work`, b2 on `/work`).
    let b1 = vfs.branch_create(ROOT, "/work", 11).unwrap().id;
    let b2 = vfs.branch_create(ROOT, "/work", 12).unwrap().id;
    let m1 = format!("/missions/{b1}");
    let m2 = format!("/missions/{b2}");

    // --- CLASS 2: RENAME ESCAPES ---
    // Live sandbox cannot rename out of `/work` or pull from `/secret` directly or via dir symlink.
    assert_eq!(
        vfs.rename(SANDBOX, "/work/hello.txt", "/secret/stolen.txt", 20),
        Err(VfsError::Denied)
    );
    assert_eq!(
        vfs.rename(SANDBOX, "/secret/key.txt", "/work/stolen.txt", 20),
        Err(VfsError::Denied)
    );
    assert_eq!(
        vfs.rename(SANDBOX, "/work/hello.txt", "/work/dir_secret/pwn.txt", 20),
        Err(VfsError::Denied)
    );
    assert_eq!(
        vfs.rename(SANDBOX, "/work/dir_secret/key.txt", "/work/stolen.txt", 20),
        Err(VfsError::Denied)
    );

    // Cross-branch and branch<->live renames forbidden (even for ROOT!).
    assert_eq!(
        vfs.rename(
            ROOT,
            &format!("{m1}/hello.txt"),
            &format!("{m2}/hello.txt"),
            21
        ),
        Err(VfsError::CrossMount)
    );
    assert_eq!(
        vfs.rename(ROOT, &format!("{m1}/hello.txt"), "/work/moved_out.txt", 21),
        Err(VfsError::CrossMount)
    );
    assert_eq!(
        vfs.rename(ROOT, "/work/hello.txt", &format!("{m1}/moved_in.txt"), 21),
        Err(VfsError::CrossMount)
    );
    assert_eq!(
        vfs.rename(ROOT, &m1, &format!("{m1}/sub/self"), 21),
        Err(VfsError::InvalidArg)
    );
    // Intermediate symlink dir escape inside branch on rename (BOTH src and dst) denied!
    assert_eq!(
        vfs.rename(
            ROOT,
            &format!("{m1}/hello.txt"),
            &format!("{m1}/dir_secret/pwn.txt"),
            21
        ),
        Err(VfsError::Denied)
    );
    assert_eq!(
        vfs.rename(
            ROOT,
            &format!("{m1}/dir_secret/key.txt"),
            &format!("{m1}/stolen.txt"),
            21
        ),
        Err(VfsError::Denied)
    );

    // Moving a valid relative symlink `sub/rel -> ../hello.txt` up to root turns it into
    // `../hello.txt` outside branch scope -> subsequent stat/open MUST be Denied!
    vfs.symlink(ROOT, &format!("{m1}/sub/rel_ok"), "../hello.txt", 22)
        .unwrap();
    assert_eq!(
        read_all(&mut vfs, ROOT, &format!("{m1}/sub/rel_ok")).unwrap(),
        b"live-hello"
    );
    vfs.rename(
        ROOT,
        &format!("{m1}/sub/rel_ok"),
        &format!("{m1}/rel_moved"),
        23,
    )
    .unwrap();
    assert_eq!(
        vfs.stat(ROOT, &format!("{m1}/rel_moved")),
        Err(VfsError::Denied)
    );

    // --- CLASS 3: HARDLINK ESCAPES ---
    // Live sandbox cannot hardlink across scope or through intermediate dir symlink.
    assert_eq!(
        vfs.hardlink(SANDBOX, "/secret/key.txt", "/work/stolen.hard", 30),
        Err(VfsError::Denied)
    );
    assert_eq!(
        vfs.hardlink(SANDBOX, "/work/hello.txt", "/secret/pwn.hard", 30),
        Err(VfsError::Denied)
    );
    assert_eq!(
        vfs.hardlink(SANDBOX, "/work/dir_secret/key.txt", "/work/stolen.hard", 30),
        Err(VfsError::Denied)
    );
    assert_eq!(
        vfs.hardlink(SANDBOX, "/work/hello.txt", "/work/dir_secret/pwn.hard", 30),
        Err(VfsError::Denied)
    );

    // Cross-branch and branch<->live hardlinks forbidden (even for ROOT!).
    assert_eq!(
        vfs.hardlink(
            ROOT,
            &format!("{m1}/hello.txt"),
            &format!("{m2}/cross.hard"),
            31
        ),
        Err(VfsError::CrossMount)
    );
    assert_eq!(
        vfs.hardlink(ROOT, &format!("{m1}/hello.txt"), "/work/cross.hard", 31),
        Err(VfsError::CrossMount)
    );
    assert_eq!(
        vfs.hardlink(ROOT, "/work/hello.txt", &format!("{m1}/cross.hard"), 31),
        Err(VfsError::CrossMount)
    );
    // Intermediate symlink dir escape inside branch on hardlink (BOTH src and dst) denied!
    assert_eq!(
        vfs.hardlink(
            ROOT,
            &format!("{m1}/dir_secret/key.txt"),
            &format!("{m1}/stolen.hard"),
            31
        ),
        Err(VfsError::Denied)
    );
    assert_eq!(
        vfs.hardlink(
            ROOT,
            &format!("{m1}/hello.txt"),
            &format!("{m1}/dir_secret/pwn.hard"),
            31
        ),
        Err(VfsError::Denied)
    );

    // Same-branch hardlink succeeds cleanly inside scope!
    let hl = vfs
        .hardlink(
            ROOT,
            &format!("{m1}/hello.txt"),
            &format!("{m1}/hello.hard"),
            32,
        )
        .unwrap();
    assert_eq!(hl.links, 2);

    // Writing to a file that had a pre-existing hardlink outside branch scope is Denied!
    let fd = vfs
        .open(ROOT, &format!("{m1}/shared_out.txt"), OpenFlags::WRITE)
        .unwrap();
    assert_eq!(vfs.write(ROOT, fd, b"mutated", 33), Err(VfsError::Denied));
    vfs.close(ROOT, fd).unwrap();
    assert_eq!(
        vfs.truncate(ROOT, &format!("{m1}/shared_out.txt"), 0, 34),
        Err(VfsError::Denied)
    );
    assert_eq!(
        read_all(&mut vfs, ROOT, "/secret/shared_out.txt").unwrap(),
        b"shared-orig"
    );
}

#[test]
fn branch_wire_frames_and_vmo_payloads_round_trip_and_reject_malformed() {
    let requests = [
        VfsRequest {
            request_id: 1,
            payload: RequestPayload::BranchCreate {
                scope_offset: 0,
                scope_len: 5,
                tick: 100,
                out_offset: 256,
                out_capacity: 512,
            },
        },
        VfsRequest {
            request_id: 2,
            payload: RequestPayload::BranchList {
                out_offset: 256,
                out_capacity: 4096,
            },
        },
        VfsRequest {
            request_id: 3,
            payload: RequestPayload::BranchInfo {
                branch_id: 7,
                out_offset: 256,
                out_capacity: 512,
            },
        },
        VfsRequest {
            request_id: 4,
            payload: RequestPayload::BranchChanges {
                branch_id: 7,
                out_offset: 256,
                out_capacity: 4096,
            },
        },
        VfsRequest {
            request_id: 5,
            payload: RequestPayload::BranchSeal { branch_id: 7 },
        },
        VfsRequest {
            request_id: 6,
            payload: RequestPayload::BranchUnseal { branch_id: 7 },
        },
        VfsRequest {
            request_id: 7,
            payload: RequestPayload::BranchMerge {
                branch_id: 7,
                expected_generation: 42,
                tick: 101,
                out_offset: 256,
                out_capacity: 4096,
            },
        },
        VfsRequest {
            request_id: 8,
            payload: RequestPayload::BranchRefresh {
                branch_id: 7,
                tick: 102,
                out_offset: 256,
                out_capacity: 4096,
            },
        },
        VfsRequest {
            request_id: 9,
            payload: RequestPayload::BranchUndo {
                branch_id: 7,
                tick: 103,
                out_offset: 256,
                out_capacity: 4096,
            },
        },
        VfsRequest {
            request_id: 10,
            payload: RequestPayload::BranchDrop { branch_id: 7 },
        },
    ];

    for req in requests {
        let raw = req.encode();
        assert_eq!(VfsRequest::decode(&raw), Ok(req));
    }

    // Zero branch_id / zero scope_len / non-zero padding must be rejected cleanly.
    let mut bad_create = requests[0].encode_words();
    bad_create[3] = 0;
    assert_eq!(
        VfsRequest::decode_words(bad_create),
        Err(WireError::InvalidValue)
    );
    let mut bad_info = requests[2].encode_words();
    bad_info[2] = 0;
    assert_eq!(
        VfsRequest::decode_words(bad_info),
        Err(WireError::InvalidValue)
    );
    let mut bad_pad = requests[4].encode_words();
    bad_pad[3] = 1;
    assert_eq!(
        VfsRequest::decode_words(bad_pad),
        Err(WireError::NonZeroPadding)
    );

    // BranchInfo & BranchStatus round-trip.
    let info = BranchInfo {
        id: 3,
        state: BranchState::Sealed,
        scope: String::from("/home/work"),
        generation: 19,
        started_tick: 555,
    };
    let info_wire = encode_branch_info(&info).unwrap();
    assert_eq!(decode_branch_info(&info_wire), Ok(info.clone()));
    let mut bad_state = info_wire.clone();
    bad_state[24] = 9;
    assert_eq!(decode_branch_info(&bad_state), Err(WireError::InvalidValue));

    let status = BranchStatus {
        info: info.clone(),
        usage: BranchUsage {
            own_blocks: 12,
            reclaimable_blocks: 18,
        },
    };
    let status_wire = encode_branch_status(&status).unwrap();
    assert_eq!(decode_branch_status(&status_wire), Ok(status));

    // BranchList round-trip + OOM-bomb rejection.
    let list = vec![
        info,
        BranchInfo {
            id: 5,
            state: BranchState::Merged,
            scope: String::from("/work"),
            generation: 27,
            started_tick: 600,
        },
    ];
    let list_wire = encode_branch_list(&list).unwrap();
    assert_eq!(decode_branch_list(&list_wire), Ok(list));
    assert_eq!(
        decode_branch_list(&u32::MAX.to_le_bytes()),
        Err(WireError::Truncated)
    );

    // BranchChanges round-trip covering all ChangeKind variants & optional fields.
    let changes = vec![
        Change {
            path: String::from("/work/new.txt"),
            old_path: None,
            kind: ChangeKind::Added,
            file_kind: FileKind::File,
            old: None,
            new: Some(Version {
                ino: 10,
                size: 42,
                generation: 9,
            }),
        },
        Change {
            path: String::from("/work/moved.txt"),
            old_path: Some(String::from("/work/orig.txt")),
            kind: ChangeKind::Moved { modified: true },
            file_kind: FileKind::File,
            old: Some(Version {
                ino: 4,
                size: 10,
                generation: 2,
            }),
            new: Some(Version {
                ino: 4,
                size: 16,
                generation: 10,
            }),
        },
        Change {
            path: String::from("/work/old_dir"),
            old_path: None,
            kind: ChangeKind::Removed,
            file_kind: FileKind::Directory,
            old: Some(Version {
                ino: 3,
                size: 0,
                generation: 1,
            }),
            new: None,
        },
    ];
    let changes_wire = encode_branch_changes(&changes).unwrap();
    assert_eq!(decode_branch_changes(&changes_wire), Ok(changes));
    assert_eq!(
        decode_branch_changes(&u32::MAX.to_le_bytes()),
        Err(WireError::Truncated)
    );

    // MergeOutcome round-trip for Applied (with settled), Conflicts (all reasons), and HeadMoved.
    let outcomes = [
        MergeOutcome::Applied {
            generation: 44,
            settled: vec![Conflict {
                path: String::from("/work/a.txt"),
                reason: ConflictReason::BothChanged,
            }],
        },
        MergeOutcome::Conflicts(vec![
            Conflict {
                path: String::from("/work/b.txt"),
                reason: ConflictReason::NameTaken,
            },
            Conflict {
                path: String::from("/work/dir"),
                reason: ConflictReason::FolderNotEmpty,
            },
            Conflict {
                path: String::from("/work"),
                reason: ConflictReason::ScopeMoved,
            },
        ]),
        MergeOutcome::HeadMoved { generation: 51 },
    ];
    for outcome in outcomes {
        let encoded = encode_merge_outcome(&outcome).unwrap();
        assert_eq!(decode_merge_outcome(&encoded), Ok(outcome));
    }
    let mut bad_outcome = encode_merge_outcome(&MergeOutcome::HeadMoved { generation: 1 }).unwrap();
    bad_outcome[0] = 99;
    assert_eq!(
        decode_merge_outcome(&bad_outcome),
        Err(WireError::InvalidValue)
    );
}

#[test]
fn open_handle_mutation_epoch_caches_reads_writes_seeks_and_invalidates_on_mutations() {
    use rustic_rusticfs::{
        BranchId, BranchUsage, DiffEntry, DirEntry, FsStats, SnapshotInfo, Stat, TreeRef,
    };
    use rustic_vfs::VfsBackend;
    use std::cell::Cell;
    use std::rc::Rc;

    struct CountingBackend {
        inner: RusticFsBackend<MemoryBlockDevice>,
        lstat_calls: Rc<Cell<usize>>,
    }

    impl VfsBackend for CountingBackend {
        fn stat(&self, path: &str) -> Result<Stat, VfsError> {
            self.inner.stat(path)
        }
        fn lstat(&self, path: &str) -> Result<Stat, VfsError> {
            self.lstat_calls.set(self.lstat_calls.get() + 1);
            self.inner.lstat(path)
        }
        fn readdir(&self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
            self.inner.readdir(path)
        }
        fn mkdir(&mut self, path: &str, tick: u64) -> Result<Stat, VfsError> {
            self.inner.mkdir(path, tick)
        }
        fn create_file(&mut self, path: &str, tick: u64) -> Result<Stat, VfsError> {
            self.inner.create_file(path, tick)
        }
        fn read_at(&self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize, VfsError> {
            self.inner.read_at(path, offset, out)
        }
        fn write_at(
            &mut self,
            path: &str,
            offset: u64,
            data: &[u8],
            tick: u64,
        ) -> Result<usize, VfsError> {
            self.inner.write_at(path, offset, data, tick)
        }
        fn truncate(&mut self, path: &str, new_size: u64, tick: u64) -> Result<(), VfsError> {
            self.inner.truncate(path, new_size, tick)
        }
        fn unlink(&mut self, path: &str, tick: u64) -> Result<(), VfsError> {
            self.inner.unlink(path, tick)
        }
        fn rmdir(&mut self, path: &str, tick: u64) -> Result<(), VfsError> {
            self.inner.rmdir(path, tick)
        }
        fn rename(&mut self, old_path: &str, new_path: &str, tick: u64) -> Result<(), VfsError> {
            self.inner.rename(old_path, new_path, tick)
        }
        fn sync(&mut self) -> Result<(), VfsError> {
            self.inner.sync()
        }
        fn stats(&self) -> FsStats {
            self.inner.stats()
        }
        fn snapshot_create(&mut self, name: &str, tick: u64) -> Result<SnapshotInfo, VfsError> {
            self.inner.snapshot_create(name, tick)
        }
        fn snapshot_list(&self) -> Result<Vec<SnapshotInfo>, VfsError> {
            self.inner.snapshot_list()
        }
        fn snapshot_rollback(&mut self, name: &str, tick: u64) -> Result<(), VfsError> {
            self.inner.snapshot_rollback(name, tick)
        }
        fn snapshot_delete(&mut self, name: &str) -> Result<(), VfsError> {
            self.inner.snapshot_delete(name)
        }
        fn snapshot_diff(
            &self,
            from_snap: Option<&str>,
            to_snap: Option<&str>,
        ) -> Result<Vec<DiffEntry>, VfsError> {
            self.inner.snapshot_diff(from_snap, to_snap)
        }
        fn symlink(&mut self, link_path: &str, target: &str, tick: u64) -> Result<Stat, VfsError> {
            self.inner.symlink(link_path, target, tick)
        }
        fn readlink(&self, path: &str) -> Result<String, VfsError> {
            self.inner.readlink(path)
        }
        fn hardlink(
            &mut self,
            existing_path: &str,
            new_path: &str,
            tick: u64,
        ) -> Result<Stat, VfsError> {
            self.inner.hardlink(existing_path, new_path, tick)
        }
        fn stat_in(&self, tree: TreeRef, path: &str) -> Result<Stat, VfsError> {
            self.inner.stat_in(tree, path)
        }
        fn lstat_in(&self, tree: TreeRef, path: &str) -> Result<Stat, VfsError> {
            self.lstat_calls.set(self.lstat_calls.get() + 1);
            self.inner.lstat_in(tree, path)
        }
        fn readdir_in(&self, tree: TreeRef, path: &str) -> Result<Vec<DirEntry>, VfsError> {
            self.inner.readdir_in(tree, path)
        }
        fn mkdir_in(&mut self, tree: TreeRef, path: &str, tick: u64) -> Result<Stat, VfsError> {
            self.inner.mkdir_in(tree, path, tick)
        }
        fn create_file_in(
            &mut self,
            tree: TreeRef,
            path: &str,
            tick: u64,
        ) -> Result<Stat, VfsError> {
            self.inner.create_file_in(tree, path, tick)
        }
        fn read_at_in(
            &self,
            tree: TreeRef,
            path: &str,
            offset: u64,
            out: &mut [u8],
        ) -> Result<usize, VfsError> {
            self.inner.read_at_in(tree, path, offset, out)
        }
        fn write_at_in(
            &mut self,
            tree: TreeRef,
            path: &str,
            offset: u64,
            data: &[u8],
            tick: u64,
        ) -> Result<usize, VfsError> {
            self.inner.write_at_in(tree, path, offset, data, tick)
        }
        fn truncate_in(
            &mut self,
            tree: TreeRef,
            path: &str,
            new_size: u64,
            tick: u64,
        ) -> Result<(), VfsError> {
            self.inner.truncate_in(tree, path, new_size, tick)
        }
        fn unlink_in(&mut self, tree: TreeRef, path: &str, tick: u64) -> Result<(), VfsError> {
            self.inner.unlink_in(tree, path, tick)
        }
        fn rmdir_in(&mut self, tree: TreeRef, path: &str, tick: u64) -> Result<(), VfsError> {
            self.inner.rmdir_in(tree, path, tick)
        }
        fn rename_in(
            &mut self,
            tree: TreeRef,
            old_path: &str,
            new_path: &str,
            tick: u64,
        ) -> Result<(), VfsError> {
            self.inner.rename_in(tree, old_path, new_path, tick)
        }
        fn symlink_in(
            &mut self,
            tree: TreeRef,
            link_path: &str,
            target: &str,
            tick: u64,
        ) -> Result<Stat, VfsError> {
            self.inner.symlink_in(tree, link_path, target, tick)
        }
        fn readlink_in(&self, tree: TreeRef, path: &str) -> Result<String, VfsError> {
            self.inner.readlink_in(tree, path)
        }
        fn hardlink_in(
            &mut self,
            tree: TreeRef,
            existing_path: &str,
            new_path: &str,
            tick: u64,
        ) -> Result<Stat, VfsError> {
            self.inner.hardlink_in(tree, existing_path, new_path, tick)
        }
        fn branch_create(&mut self, scope: &str, tick: u64) -> Result<BranchInfo, VfsError> {
            self.inner.branch_create(scope, tick)
        }
        fn branch_ids(&self) -> Result<Vec<BranchId>, VfsError> {
            self.inner.branch_ids()
        }
        fn branch_info(&self, id: BranchId) -> Result<BranchInfo, VfsError> {
            self.inner.branch_info(id)
        }
        fn branch_usage(&self, id: BranchId) -> Result<BranchUsage, VfsError> {
            self.inner.branch_usage(id)
        }
        fn branch_changes(&self, id: BranchId) -> Result<Vec<Change>, VfsError> {
            self.inner.branch_changes(id)
        }
        fn branch_seal(&mut self, id: BranchId) -> Result<u64, VfsError> {
            self.inner.branch_seal(id)
        }
        fn branch_unseal(&mut self, id: BranchId) -> Result<(), VfsError> {
            self.inner.branch_unseal(id)
        }
        fn branch_merge(
            &mut self,
            id: BranchId,
            expected_generation: u64,
            tick: u64,
        ) -> Result<MergeOutcome, VfsError> {
            self.inner.branch_merge(id, expected_generation, tick)
        }
        fn branch_refresh(&mut self, id: BranchId, tick: u64) -> Result<MergeOutcome, VfsError> {
            self.inner.branch_refresh(id, tick)
        }
        fn branch_undo(&mut self, id: BranchId, tick: u64) -> Result<MergeOutcome, VfsError> {
            self.inner.branch_undo(id, tick)
        }
        fn branch_drop(&mut self, id: BranchId) -> Result<(), VfsError> {
            self.inner.branch_drop(id)
        }
    }

    let lstat_calls = Rc::new(Cell::new(0usize));
    let mut vfs = Vfs::new();
    let dev = MemoryBlockDevice::new(1024);
    let fs = RusticFs::format(dev, 1024).expect("format rusticfs");
    vfs.mount(
        "/",
        Box::new(CountingBackend {
            inner: RusticFsBackend::new(fs),
            lstat_calls: Rc::clone(&lstat_calls),
        }),
    )
    .unwrap();
    vfs.register_client(ROOT, CapabilityRoot::new("/", VfsRights::ALL).unwrap())
        .unwrap();
    vfs.mkdir(ROOT, "/work", 1).unwrap();
    vfs.mkdir(ROOT, "/work/sub", 1).unwrap();
    vfs.mkdir(ROOT, "/secret", 1).unwrap();
    write_file(&mut vfs, ROOT, "/secret/key.txt", b"TOP-SECRET", 2);
    let payload: Vec<u8> = (0u8..=255).cycle().take(1024).collect();
    write_file(&mut vfs, ROOT, "/work/sub/big.bin", &payload, 2);
    vfs.register_client(
        SANDBOX,
        CapabilityRoot::new(
            "/work",
            VfsRights::READ | VfsRights::WRITE | VfsRights::CREATE | VfsRights::DELETE,
        )
        .unwrap(),
    )
    .unwrap();

    // 1. Sequential chunked reads & SeekFrom::End hit the O(1) epoch cache with ZERO `lstat` I/O!
    let rfd = vfs
        .open(SANDBOX, "/work/sub/big.bin", OpenFlags::READ)
        .unwrap();
    lstat_calls.set(0);
    let mut got = Vec::new();
    let mut chunk = [0u8; 64];
    loop {
        let n = vfs.read(SANDBOX, rfd, &mut chunk).unwrap();
        if n == 0 {
            break;
        }
        got.extend_from_slice(&chunk[..n]);
    }
    assert_eq!(got, payload);
    assert_eq!(vfs.seek(SANDBOX, rfd, SeekFrom::End(-64)).unwrap(), 960);
    assert_eq!(vfs.read(SANDBOX, rfd, &mut chunk).unwrap(), 64);
    assert_eq!(&chunk, &payload[960..]);
    assert_eq!(
        lstat_calls.get(),
        0,
        "cached sequential read + seek(End) must perform zero lstat walks"
    );

    // 2. Sequential chunked writes hit the O(1) epoch cache with ZERO `lstat` I/O!
    let wfd = vfs
        .open_at_tick(
            SANDBOX,
            "/work/sub/out.bin",
            OpenFlags::READ | OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE,
            3,
        )
        .unwrap();
    lstat_calls.set(0);
    for idx in 0..16u8 {
        let block = [idx; 32];
        assert_eq!(vfs.write(SANDBOX, wfd, &block, 4).unwrap(), 32);
    }
    assert_eq!(
        lstat_calls.get(),
        0,
        "cached sequential write must perform zero lstat walks"
    );

    // 3. Namespace mutation (mount/unmount) bumps epoch and forces re-verification once,
    //    then subsequent reads are cached again!
    vfs.mount("/tmp", Box::new(TmpFs::new(4096))).unwrap();
    lstat_calls.set(0);
    assert_eq!(vfs.seek(SANDBOX, rfd, SeekFrom::Start(0)).unwrap(), 0);
    assert_eq!(vfs.read(SANDBOX, rfd, &mut chunk).unwrap(), 64);
    assert!(
        lstat_calls.get() > 0,
        "mount must invalidate handle epoch cache"
    );
    lstat_calls.set(0);
    assert_eq!(vfs.read(SANDBOX, rfd, &mut chunk).unwrap(), 64);
    assert_eq!(
        lstat_calls.get(),
        0,
        "handle must re-cache after successful re-verification"
    );
    vfs.unmount("/tmp").unwrap();

    // 4. Snapshot rollback into an escaping symlink immediately blocks open fd!
    vfs.unlink(ROOT, "/work/sub/out.bin", 5).unwrap();
    vfs.symlink(ROOT, "/work/sub/out.bin", "/secret/key.txt", 6)
        .unwrap();
    vfs.snapshot_create(ROOT, "/", "has-escape", 7).unwrap();
    vfs.unlink(ROOT, "/work/sub/out.bin", 8).unwrap();
    write_file(&mut vfs, ROOT, "/work/sub/out.bin", b"safe-content", 9);
    vfs.close(SANDBOX, wfd).unwrap();

    let safe_fd = vfs
        .open(
            SANDBOX,
            "/work/sub/out.bin",
            OpenFlags::READ | OpenFlags::WRITE,
        )
        .unwrap();
    let mut small = [0u8; 16];
    assert_eq!(vfs.read(SANDBOX, safe_fd, &mut small).unwrap(), 12);
    vfs.snapshot_rollback(ROOT, "/", "has-escape", 10).unwrap();
    assert_eq!(
        vfs.read(SANDBOX, safe_fd, &mut small),
        Err(VfsError::Denied)
    );
    assert_eq!(
        vfs.write(SANDBOX, safe_fd, b"pwn", 11),
        Err(VfsError::Denied)
    );
    assert_eq!(
        vfs.seek(SANDBOX, safe_fd, SeekFrom::End(0)),
        Err(VfsError::Denied)
    );
    vfs.close(SANDBOX, safe_fd).unwrap();
    vfs.close(SANDBOX, rfd).unwrap();

    // 5. Branch drop invalidates open branch handle epoch immediately!
    let bid = vfs.branch_create(ROOT, "/work", 12).unwrap().id;
    let bpath = format!("/missions/{bid}/sub/big.bin");
    let bfd = vfs.open(ROOT, &bpath, OpenFlags::READ).unwrap();
    lstat_calls.set(0);
    assert_eq!(vfs.read(ROOT, bfd, &mut chunk).unwrap(), 64);
    assert_eq!(lstat_calls.get(), 0);
    vfs.branch_drop(ROOT, bid).unwrap();
    assert_eq!(vfs.read(ROOT, bfd, &mut chunk), Err(VfsError::NotFound));
    vfs.close(ROOT, bfd).unwrap();
}
