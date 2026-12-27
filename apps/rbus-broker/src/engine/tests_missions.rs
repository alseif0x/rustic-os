// SPDX-License-Identifier: Apache-2.0
//! End-to-end persistent mission tests backed by real `RusticFs<MemoryBlockDevice>` + `Vfs`:
//! - Full lifecycle: `open` -> `step` & `vfs.*(mission_id)` & `/missions/<bid>/...` -> `diff` ->
//!   `submit` (sealed + SHA-256 digest) -> `request_changes` -> `refresh` -> `merge` (atomic
//!   3-way) -> `undo` (scoped `branch_undo`)
//! - External live edit detection via real `Stat.generation` (outside broker!)
//! - Reboot persistence & boot suspension (`/var/agents/missions/*.meta` reload, grants never
//!   revive, orphans surfaced without auto-delete or auto-merge)
//! - `snap.rollback` reconciliation surfacing drift and orphan RusticFS branches
//! - Review file/byte quota checks

use alloc::boxed::Box;
use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use rustic_rbus::{ActionMask, RBusError, Value};
use rustic_rusticfs::{
    BLOCK_SIZE, BlockDevice, Error as RfsError, MIN_BLOCKS, MemoryBlockDevice, RusticFs,
};
use rustic_sdk::vfs::{
    BranchId, BranchInfo, BranchStatus, Change, DiffEntry, DirEntry, MergeOutcome, OpenFlags,
    SnapshotInfo, Stat, VfsError, VfsRights,
};
use rustic_vfs::{CapabilityRoot, ClientId, RusticFsBackend, Vfs};

use super::tests_authority::{call, detail, s};
use super::tests_core::{ADMIN, AGENT, vfs_read_req, vfs_write_req};
use super::*;
use crate::mission::{MAX_REVIEW_BYTES, MAX_REVIEW_FILES, MISSIONS_DIR, ReconcileStatus};

/// Shared in-memory block device so a second `RusticFs::mount` simulates a full reboot.
#[derive(Clone)]
struct SharedMemDev(Rc<RefCell<MemoryBlockDevice>>);

impl SharedMemDev {
    fn new(blocks: usize) -> Self {
        Self(Rc::new(RefCell::new(MemoryBlockDevice::new(blocks))))
    }
}

impl BlockDevice for SharedMemDev {
    fn block_count(&self) -> u64 {
        self.0.borrow().block_count()
    }

    fn read_block(&self, block: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), RfsError> {
        self.0.borrow().read_block(block, out)
    }

    fn write_block(&mut self, block: u64, data: &[u8; BLOCK_SIZE]) -> Result<(), RfsError> {
        self.0.borrow_mut().write_block(block, data)
    }

    fn flush(&mut self) -> Result<(), RfsError> {
        self.0.borrow_mut().flush()
    }

    fn discard(&mut self, start_block: u64, block_count: u64) -> Result<(), RfsError> {
        self.0.borrow_mut().discard(start_block, block_count)
    }
}

/// Real `BrokerFs` backed by `rustic_vfs::Vfs` + `rustic_rusticfs::RusticFs<SharedMemDev>`.
struct RealVfsFs {
    vfs: Vfs,
    client: ClientId,
    tick: u64,
}

impl RealVfsFs {
    fn format_fresh(dev: SharedMemDev) -> Self {
        let total_blocks = dev.block_count();
        let rfs = RusticFs::format(dev, total_blocks).expect("format RusticFS");
        Self::from_rusticfs(rfs)
    }

    fn remount(dev: SharedMemDev) -> Self {
        let rfs = RusticFs::mount(dev).expect("remount RusticFS");
        Self::from_rusticfs(rfs)
    }

    fn from_rusticfs(rfs: RusticFs<SharedMemDev>) -> Self {
        let mut vfs = Vfs::new();
        vfs.mount("/", Box::new(RusticFsBackend::new(rfs)))
            .expect("mount /");
        let client = ClientId(1);
        vfs.register_client(
            client,
            CapabilityRoot::new("/", VfsRights::ALL).expect("root cap"),
        )
        .expect("register broker client");
        Self {
            vfs,
            client,
            tick: 100,
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.saturating_add(1);
        self.tick
    }

    /// Simulates an external process writing directly to RusticFS/VFS outside `BrokerEngine`.
    fn external_write(&mut self, path: &str, data: &[u8]) {
        let t = self.next_tick();
        let fd = self
            .vfs
            .open_at_tick(
                self.client,
                path,
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE,
                t,
            )
            .expect("external open");
        self.vfs
            .write(self.client, fd, data, t)
            .expect("external write");
        self.vfs.close(self.client, fd).expect("external close");
    }
}

impl BrokerFs for RealVfsFs {
    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, VfsError> {
        let fd = self.vfs.open(self.client, path, OpenFlags::READ)?;
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match self.vfs.read(self.client, fd, &mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(err) => {
                    let _ = self.vfs.close(self.client, fd);
                    return Err(err);
                }
            }
        }
        self.vfs.close(self.client, fd)?;
        Ok(out)
    }

    fn write_file(&mut self, path: &str, data: &[u8], append: bool) -> Result<(), VfsError> {
        let t = self.next_tick();
        let flags = if append {
            OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::APPEND
        } else {
            OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE
        };
        let fd = self.vfs.open_at_tick(self.client, path, flags, t)?;
        let mut off = 0usize;
        while off < data.len() {
            match self.vfs.write(self.client, fd, &data[off..], t) {
                Ok(0) => {
                    let _ = self.vfs.close(self.client, fd);
                    return Err(VfsError::Io);
                }
                Ok(n) => off += n,
                Err(err) => {
                    let _ = self.vfs.close(self.client, fd);
                    return Err(err);
                }
            }
        }
        self.vfs.close(self.client, fd)
    }

    fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
        self.vfs.readdir(self.client, path)
    }

    fn stat(&mut self, path: &str) -> Result<Stat, VfsError> {
        self.vfs.stat(self.client, path)
    }

    fn mkdir(&mut self, path: &str) -> Result<u64, VfsError> {
        let t = self.next_tick();
        self.vfs.mkdir(self.client, path, t).map(|st| st.ino)
    }

    fn unlink(&mut self, path: &str) -> Result<(), VfsError> {
        let t = self.next_tick();
        self.vfs.unlink(self.client, path, t)
    }

    fn rmdir(&mut self, path: &str) -> Result<(), VfsError> {
        let t = self.next_tick();
        self.vfs.rmdir(self.client, path, t)
    }

    fn rename(&mut self, old_path: &str, new_path: &str) -> Result<(), VfsError> {
        let t = self.next_tick();
        self.vfs.rename(self.client, old_path, new_path, t)
    }

    fn sync_path(&mut self, path: &str) -> Result<(), VfsError> {
        self.vfs.sync_path(self.client, path)
    }

    fn snap_create(&mut self, mount_path: &str, name: &str) -> Result<(u64, u64), VfsError> {
        let t = self.next_tick();
        self.vfs
            .snapshot_create(self.client, mount_path, name, t)
            .map(|info| (info.id, info.generation))
    }

    fn snap_list(&mut self, mount_path: &str) -> Result<Vec<SnapshotInfo>, VfsError> {
        self.vfs.snapshot_list(self.client, mount_path)
    }

    fn snap_rollback(&mut self, mount_path: &str, name: &str) -> Result<(), VfsError> {
        let t = self.next_tick();
        self.vfs.snapshot_rollback(self.client, mount_path, name, t)
    }

    fn snap_delete(&mut self, mount_path: &str, name: &str) -> Result<(), VfsError> {
        self.vfs.snapshot_delete(self.client, mount_path, name)
    }

    fn snap_diff(
        &mut self,
        mount_path: &str,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<Vec<DiffEntry>, VfsError> {
        self.vfs.snapshot_diff(self.client, mount_path, from, to)
    }

    fn branch_create(&mut self, scope: &str) -> Result<BranchInfo, VfsError> {
        let t = self.next_tick();
        self.vfs.branch_create(self.client, scope, t)
    }

    fn branch_list(&mut self) -> Result<Vec<BranchInfo>, VfsError> {
        self.vfs.branch_list(self.client)
    }

    fn branch_info(&mut self, branch_id: BranchId) -> Result<BranchStatus, VfsError> {
        self.vfs.branch_info(self.client, branch_id)
    }

    fn branch_changes(&mut self, branch_id: BranchId) -> Result<Vec<Change>, VfsError> {
        self.vfs.branch_changes(self.client, branch_id)
    }

    fn branch_seal(&mut self, branch_id: BranchId) -> Result<u64, VfsError> {
        self.vfs.branch_seal(self.client, branch_id)
    }

    fn branch_unseal(&mut self, branch_id: BranchId) -> Result<(), VfsError> {
        self.vfs.branch_unseal(self.client, branch_id)
    }

    fn branch_merge(
        &mut self,
        branch_id: BranchId,
        expected_generation: u64,
    ) -> Result<MergeOutcome, VfsError> {
        let t = self.next_tick();
        self.vfs
            .branch_merge(self.client, branch_id, expected_generation, t)
    }

    fn branch_refresh(&mut self, branch_id: BranchId) -> Result<MergeOutcome, VfsError> {
        let t = self.next_tick();
        self.vfs.branch_refresh(self.client, branch_id, t)
    }

    fn branch_undo(&mut self, branch_id: BranchId) -> Result<MergeOutcome, VfsError> {
        let t = self.next_tick();
        self.vfs.branch_undo(self.client, branch_id, t)
    }

    fn branch_drop(&mut self, branch_id: BranchId) -> Result<(), VfsError> {
        self.vfs.branch_drop(self.client, branch_id)
    }

    fn vault_unlock(&mut self, _passphrase: &str) -> Result<(bool, u64), VfsError> {
        Err(VfsError::Unsupported)
    }

    fn vault_lock(&mut self) -> Result<u64, VfsError> {
        Err(VfsError::Unsupported)
    }

    fn vault_status(&mut self) -> Result<(bool, bool, u64), VfsError> {
        Ok((false, false, 0))
    }
}

fn fresh_real_engine() -> (SharedMemDev, BrokerEngine<RealVfsFs>) {
    let dev = SharedMemDev::new((MIN_BLOCKS as usize).max(1024));
    let mut fs = RealVfsFs::format_fresh(dev.clone());
    fs.mkdir("/work").unwrap();
    fs.write_file("/work/doc.txt", b"v1 baseline\n", false)
        .unwrap();
    fs.write_file("/work/other.txt", b"untouched\n", false)
        .unwrap();
    (dev, BrokerEngine::new(fs))
}

#[test]
fn real_rusticfs_persistent_mission_lifecycle_digest_merge_and_scoped_undo() {
    let (_dev, mut engine) = fresh_real_engine();

    // Admin opens a persistent mission for AGENT on /work.
    let opened = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "open",
            "/work",
            &[
                ("name", s("refactor-doc")),
                ("scope", s("/work")),
                ("subject_pid", Value::U64(AGENT.subject.pid)),
            ],
        ),
        10,
    );
    assert_eq!(opened.status, Ok(()));
    let mid = opened
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap();
    let bid = opened
        .payload
        .get("branch_id")
        .and_then(Value::as_u64)
        .unwrap();

    // Persisted .meta record exists on RusticFS under /var/agents/missions/<id>.meta.
    let meta_path = format!("{MISSIONS_DIR}/{mid}.meta");
    let meta_bytes = engine.fs.read_file(&meta_path).expect(".meta persisted");
    let meta_text = core::str::from_utf8(&meta_bytes).unwrap();
    assert!(meta_text.contains("name=refactor-doc"));
    assert!(meta_text.contains("state=open"));

    // Agent writes via `vfs.write` with `mission_id` AND via direct `/missions/<bid>/...`.
    let w1 = engine.handle_call(
        AGENT,
        &call(
            "vfs",
            "write",
            "/work/doc.txt",
            &[
                ("path", s("/work/doc.txt")),
                ("content", s("v2 agent staged\n")),
                ("mission_id", Value::U64(mid)),
            ],
        ),
        11,
    );
    assert_eq!(w1.status, Ok(()));
    let w2 = engine.handle_call(
        AGENT,
        &call(
            "vfs",
            "write",
            &format!("/missions/{bid}/added.txt"),
            &[
                ("path", s(&format!("/missions/{bid}/added.txt"))),
                ("content", s("brand new file\n")),
            ],
        ),
        12,
    );
    assert_eq!(w2.status, Ok(()));

    // Live /work is completely untouched until human merge!
    assert_eq!(
        engine.fs.read_file("/work/doc.txt").unwrap(),
        b"v1 baseline\n"
    );
    assert_eq!(
        engine.fs.read_file("/work/added.txt"),
        Err(VfsError::NotFound)
    );

    // Agent submits mission -> branch sealed & deterministic SHA-256 digest computed.
    let submitted = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "submit",
            "service:mission",
            &[("mission_id", Value::U64(mid)), ("comment", s("ready"))],
        ),
        13,
    );
    assert_eq!(submitted.status, Ok(()));
    let digest = String::from(
        submitted
            .payload
            .get("review_digest")
            .and_then(Value::as_str)
            .unwrap(),
    );
    assert_eq!(digest.len(), 64);

    // While sealed/submitted, agent writes are rejected until request_changes.
    let while_sealed = engine.handle_call(
        AGENT,
        &call(
            "vfs",
            "write",
            "/work/doc.txt",
            &[
                ("path", s("/work/doc.txt")),
                ("content", s("should fail")),
                ("mission_id", Value::U64(mid)),
            ],
        ),
        14,
    );
    assert_eq!(while_sealed.status, Err(RBusError::Invalid));

    // Admin requests changes -> Submitted -> Open, branch unsealed.
    let req_chg = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "request_changes",
            "service:mission",
            &[
                ("mission_id", Value::U64(mid)),
                ("comment", s("add footer")),
            ],
        ),
        15,
    );
    assert_eq!(req_chg.status, Ok(()));

    // Agent updates and re-submits.
    let w3 = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "step",
            "service:mission",
            &[
                ("mission_id", Value::U64(mid)),
                ("op", s("write")),
                ("path", s("/work/doc.txt")),
                ("content", s("v2 agent staged\nfooter\n")),
            ],
        ),
        16,
    );
    assert_eq!(w3.status, Ok(()));
    let sub2 = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "submit",
            "service:mission",
            &[("mission_id", Value::U64(mid))],
        ),
        17,
    );
    assert_eq!(sub2.status, Ok(()));
    let digest2 = String::from(
        sub2.payload
            .get("review_digest")
            .and_then(Value::as_str)
            .unwrap(),
    );
    assert_ne!(digest, digest2);

    // Wrong expected_digest is refused!
    let bad_merge = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "merge",
            "service:mission",
            &[
                ("mission_id", Value::U64(mid)),
                ("expected_digest", s(&digest)),
            ],
        ),
        18,
    );
    assert_eq!(bad_merge.status, Err(RBusError::Conflict));
    assert_eq!(detail(&bad_merge), Some("review_digest_mismatch"));

    // Matching expected_digest merges atomically into live RusticFS!
    let merged = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "merge",
            "service:mission",
            &[
                ("mission_id", Value::U64(mid)),
                ("expected_digest", s(&digest2)),
            ],
        ),
        19,
    );
    assert_eq!(merged.status, Ok(()));
    assert_eq!(
        engine.fs.read_file("/work/doc.txt").unwrap(),
        b"v2 agent staged\nfooter\n"
    );
    assert_eq!(
        engine.fs.read_file("/work/added.txt").unwrap(),
        b"brand new file\n"
    );

    // Scoped `mission.undo` reverts ONLY the merged mission via RusticFS `branch_undo`!
    let undone = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "undo",
            "service:mission",
            &[("mission_id", Value::U64(mid))],
        ),
        20,
    );
    assert_eq!(undone.status, Ok(()));
    assert_eq!(
        engine.fs.read_file("/work/doc.txt").unwrap(),
        b"v1 baseline\n"
    );
    assert_eq!(
        engine.fs.read_file("/work/added.txt"),
        Err(VfsError::NotFound)
    );
    assert_eq!(engine.missions.get(mid).unwrap().state.as_str(), "undone");
}

#[test]
fn stat_generation_detects_external_edits_and_refuses_conflicting_mission_merge() {
    let (_dev, mut engine) = fresh_real_engine();

    // 1. Broker reads real Stat.generation; an external VFS write bumps it immediately.
    let r1 = engine.handle_call(ADMIN, &vfs_read_req("/work/doc.txt"), 10);
    let gen1 = r1.new_version.expect("real Stat.generation");
    assert!(gen1 > 0);

    // External process edits /work/doc.txt directly on Vfs, bypassing BrokerEngine!
    engine
        .fs
        .external_write("/work/doc.txt", b"external edit\n");

    // Stale expected_version MUST fail with Conflict (would have been missed by in-memory map!).
    let stale = engine.handle_call(
        ADMIN,
        &vfs_write_req("/work/doc.txt", "stale broker write\n", Some(gen1), None),
        11,
    );
    assert_eq!(stale.status, Err(RBusError::Conflict));
    assert!(stale.new_version.unwrap() > gen1);
    assert_eq!(
        engine.fs.read_file("/work/doc.txt").unwrap(),
        b"external edit\n"
    );

    // 2. Mission staged edit conflicts with subsequent external live edit -> diff flags it,
    //    merge refuses with Conflict and transitions Submitted -> Open!
    let opened = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "open",
            "/work",
            &[("name", s("conf-test")), ("scope", s("/work"))],
        ),
        12,
    );
    let mid = opened
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap();
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "mission",
                    "step",
                    "service:mission",
                    &[
                        ("mission_id", Value::U64(mid)),
                        ("op", s("write")),
                        ("path", s("/work/doc.txt")),
                        ("content", s("agent branch version\n")),
                    ],
                ),
                13,
            )
            .status,
        Ok(())
    );
    let sub_conf = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "submit",
            "service:mission",
            &[("mission_id", Value::U64(mid))],
        ),
        14,
    );
    assert_eq!(sub_conf.status, Ok(()));
    let conf_digest = String::from(
        sub_conf
            .payload
            .get("review_digest")
            .and_then(Value::as_str)
            .unwrap(),
    );

    // Concurrent external edit on live /work/doc.txt!
    engine
        .fs
        .external_write("/work/doc.txt", b"live concurrent edit\n");

    let diff = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "diff",
            "service:mission",
            &[("mission_id", Value::U64(mid))],
        ),
        15,
    );
    assert_eq!(diff.status, Ok(()));
    assert_eq!(
        diff.payload.get("conflicts").and_then(Value::as_u64),
        Some(1)
    );

    let merge = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "merge",
            "service:mission",
            &[
                ("mission_id", Value::U64(mid)),
                ("expected_review_digest", s(&conf_digest)),
            ],
        ),
        16,
    );
    assert_eq!(merge.status, Err(RBusError::Conflict));
    // Live file untouched and mission transitioned Submitted -> Open!
    assert_eq!(
        engine.fs.read_file("/work/doc.txt").unwrap(),
        b"live concurrent edit\n"
    );
    assert_eq!(engine.missions.get(mid).unwrap().state.as_str(), "open");

    // Non-overlapping edit on another file CAN refresh cleanly onto new live tree.
    let m2 = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "open",
            "/work",
            &[("name", s("clean-rebase")), ("scope", s("/work"))],
        ),
        17,
    );
    let mid2 = m2
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap();
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "mission",
                    "step",
                    "service:mission",
                    &[
                        ("mission_id", Value::U64(mid2)),
                        ("op", s("write")),
                        ("path", s("/work/other.txt")),
                        ("content", s("clean update\n")),
                    ],
                ),
                18,
            )
            .status,
        Ok(())
    );
    engine
        .fs
        .external_write("/work/doc.txt", b"another live edit\n");
    let refreshed = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "refresh",
            "service:mission",
            &[("mission_id", Value::U64(mid2))],
        ),
        19,
    );
    assert_eq!(refreshed.status, Ok(()));
    let sub2 = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "submit",
            "service:mission",
            &[("mission_id", Value::U64(mid2))],
        ),
        19,
    );
    assert_eq!(sub2.status, Ok(()));
    let digest2 = String::from(
        sub2.payload
            .get("review_digest")
            .and_then(Value::as_str)
            .unwrap(),
    );
    let merged2 = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "merge",
            "service:mission",
            &[
                ("mission_id", Value::U64(mid2)),
                ("expected_review_digest", s(&digest2)),
            ],
        ),
        20,
    );
    assert_eq!(merged2.status, Ok(()));
    assert_eq!(
        engine.fs.read_file("/work/doc.txt").unwrap(),
        b"another live edit\n"
    );
    assert_eq!(
        engine.fs.read_file("/work/other.txt").unwrap(),
        b"clean update\n"
    );
}

#[test]
fn reboot_suspends_active_missions_never_revives_grants_and_surfaces_orphans() {
    let (dev, mut engine1) = fresh_real_engine();

    // Open two missions before reboot: #1 left Open, #2 Submitted.
    let m1 = engine1.handle_call(
        ADMIN,
        &call(
            "mission",
            "open",
            "/work",
            &[
                ("name", s("open-before-reboot")),
                ("scope", s("/work")),
                ("subject_pid", Value::U64(AGENT.subject.pid)),
            ],
        ),
        10,
    );
    assert_eq!(m1.status, Ok(()));
    let mid1 = m1
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap();
    assert_eq!(
        engine1
            .handle_call(
                AGENT,
                &call(
                    "mission",
                    "step",
                    "service:mission",
                    &[
                        ("mission_id", Value::U64(mid1)),
                        ("op", s("write")),
                        ("path", s("/work/persisted.txt")),
                        ("content", s("survived reboot\n")),
                    ],
                ),
                11,
            )
            .status,
        Ok(())
    );

    let m2 = engine1.handle_call(
        ADMIN,
        &call(
            "mission",
            "open",
            "/work",
            &[
                ("name", s("submitted-before-reboot")),
                ("scope", s("/work")),
                ("subject_pid", Value::U64(AGENT.subject.pid)),
            ],
        ),
        12,
    );
    let mid2 = m2
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap();
    assert_eq!(
        engine1
            .handle_call(
                AGENT,
                &call(
                    "mission",
                    "submit",
                    "service:mission",
                    &[("mission_id", Value::U64(mid2))],
                ),
                13,
            )
            .status,
        Ok(())
    );

    // Also create a raw orphan RusticFS branch with no `/var/agents/missions/*.meta` record.
    let orphan = engine1.fs.branch_create("/work").unwrap();
    engine1.fs.sync_path("/").unwrap();
    drop(engine1);

    // --- SIMULATED REBOOT: remount same block device into a brand-new BrokerEngine ---
    let fs2 = RealVfsFs::remount(dev);
    let mut engine2 = BrokerEngine::new(fs2);

    // 1. Both previously active missions MUST be Suspended (boot_suspended) with zero grants.
    for mid in [mid1, mid2] {
        let rec = engine2.missions.get(mid).expect("loaded across reboot");
        assert_eq!(rec.state.as_str(), "suspended");
        assert_eq!(rec.reconcile_status, ReconcileStatus::BootSuspended);
        assert!(rec.grant_ids.is_empty());
    }
    assert!(
        engine2.authority().list_grants().is_empty(),
        "ephemeral grants must NEVER revive across reboot"
    );

    // 2. AGENT cannot mutate the suspended mission after reboot!
    let denied = engine2.handle_call(
        AGENT,
        &call(
            "mission",
            "step",
            "service:mission",
            &[
                ("mission_id", Value::U64(mid1)),
                ("op", s("write")),
                ("path", s("/work/persisted.txt")),
                ("content", s("unauthorized")),
            ],
        ),
        20,
    );
    assert_eq!(denied.status, Err(RBusError::Denied));

    // 3. Orphan RusticFS branch is explicitly surfaced in `mission.list` and NEVER auto-deleted!
    let listed = engine2.handle_call(ADMIN, &call("mission", "list", "", &[]), 21);
    assert_eq!(listed.status, Ok(()));
    let orphans = listed
        .payload
        .get("orphans")
        .and_then(Value::as_list)
        .unwrap();
    assert_eq!(orphans.len(), 1);
    assert_eq!(
        orphans[0].get("branch_id").and_then(Value::as_u64),
        Some(orphan.id)
    );
    assert!(engine2.fs.branch_info(orphan.id).is_ok());

    // 4. Admin explicitly resumes mid1 -> staged file from before reboot is intact and mergeable!
    let resumed = engine2.handle_call(
        ADMIN,
        &call(
            "mission",
            "resume",
            "service:mission",
            &[("mission_id", Value::U64(mid1))],
        ),
        22,
    );
    assert_eq!(resumed.status, Ok(()));
    let submitted = engine2.handle_call(
        ADMIN,
        &call(
            "mission",
            "submit",
            "service:mission",
            &[("mission_id", Value::U64(mid1))],
        ),
        22,
    );
    assert_eq!(submitted.status, Ok(()));
    let dig = String::from(
        submitted
            .payload
            .get("review_digest")
            .and_then(Value::as_str)
            .unwrap(),
    );
    let merged = engine2.handle_call(
        ADMIN,
        &call(
            "mission",
            "merge",
            "service:mission",
            &[
                ("mission_id", Value::U64(mid1)),
                ("expected_review_digest", s(&dig)),
            ],
        ),
        23,
    );
    assert_eq!(merged.status, Ok(()));
    assert_eq!(
        engine2.fs.read_file("/work/persisted.txt").unwrap(),
        b"survived reboot\n"
    );
}

#[test]
fn snap_rollback_reconciles_missions_and_surfaces_orphan_branches() {
    let (_dev, mut engine) = fresh_real_engine();

    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call("snap", "create", "/", &[("name", s("pre-mission"))]),
                10,
            )
            .status,
        Ok(())
    );

    let opened = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "open",
            "/work",
            &[("name", s("after-snap")), ("scope", s("/work"))],
        ),
        11,
    );
    let bid = opened
        .payload
        .get("branch_id")
        .and_then(Value::as_u64)
        .unwrap();

    // Rolling back the live filesystem rewinds `/var/agents/missions/` while the RusticFS branch
    // table keeps `bid` -> reconciliation must surface `bid` as an orphan, never auto-deleting it!
    let rb = engine.handle_call(
        ADMIN,
        &call("snap", "rollback", "/", &[("name", s("pre-mission"))]),
        12,
    );
    assert_eq!(rb.status, Ok(()));
    assert_eq!(
        rb.payload.get("reconcile_orphans").and_then(Value::as_u64),
        Some(1)
    );
    assert!(engine.fs.branch_info(bid).is_ok());
    assert!(engine.missions.all().is_empty());
    assert_eq!(engine.missions.last_reconcile().orphans.len(), 1);
    assert_eq!(engine.missions.last_reconcile().orphans[0].branch_id, bid);
}

#[test]
fn review_limits_reject_oversized_mission_on_submit() {
    // Direct check of the broker's review quota enforcement on mission.submit via MockFs.
    let mut fs = super::mock_fs::MockFs::new();
    fs.seed_file("/work/base.txt", b"ok\n");
    let mut engine = BrokerEngine::new(fs);
    let opened = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "open",
            "/work",
            &[("name", s("too-many")), ("scope", s("/work"))],
        ),
        10,
    );
    let mid = opened
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap();
    let bid = opened
        .payload
        .get("branch_id")
        .and_then(Value::as_u64)
        .unwrap();

    // Populate MAX_REVIEW_FILES + 1 files directly inside the mission branch.
    for i in 0..=MAX_REVIEW_FILES {
        engine
            .fs
            .write_file(&format!("/missions/{bid}/f{i}.txt"), b"x", false)
            .unwrap();
    }
    let sub = engine.handle_call(
        ADMIN,
        &call(
            "mission",
            "submit",
            "service:mission",
            &[("mission_id", Value::U64(mid))],
        ),
        11,
    );
    assert_eq!(sub.status, Err(RBusError::TooLarge));
    assert_eq!(detail(&sub), Some("review_files_limit_exceeded"));
    assert_eq!(MAX_REVIEW_BYTES, 16 * 1024 * 1024);

    // Ensure grant check still rejects ungranted callers.
    let denied = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "open",
            "/work",
            &[("name", s("ungranted")), ("scope", s("/work"))],
        ),
        12,
    );
    assert_eq!(denied.status, Err(RBusError::Denied));
    let _ = ActionMask::SNAPSHOT;
}
