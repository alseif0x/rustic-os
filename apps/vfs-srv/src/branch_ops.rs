// SPDX-License-Identifier: Apache-2.0
//! Writable CoW branch management RPC handlers for `vfs-srv`.
//!
//! Kept modularly separate from `server.rs`. All capability checks (`prefix == "/"` and
//! `READ | SNAPSHOT` or `SNAPSHOT | ADMIN`) are enforced by [`Vfs`] before any branch
//! inspection or mutation executes.

use rustic_vfs::{
    ClientId, RequestPayload, Vfs, VfsError, encode_branch_changes, encode_branch_info,
    encode_branch_list, encode_branch_status, encode_merge_outcome, merge_outcome_tag,
};

use crate::server::{read_vmo_str, write_vmo_out};

/// Dispatches branch management VFS wire operations (`BranchCreate`..`BranchDrop`).
pub(crate) fn dispatch_branch(
    vfs: &mut Vfs,
    client: ClientId,
    payload: RequestPayload,
    vmo_buf: Option<&mut [u8]>,
) -> Result<(u64, u64), VfsError> {
    match payload {
        RequestPayload::BranchCreate {
            scope_offset,
            scope_len,
            tick,
            out_offset,
            out_capacity,
        } => {
            let scope = read_vmo_str(
                vmo_buf.as_deref(),
                scope_offset,
                scope_len,
                VfsError::InvalidPath,
            )?;
            let info = vfs.branch_create(client, &scope, tick)?;
            let encoded = encode_branch_info(&info).map_err(|_| VfsError::NoSpace)?;
            let written = write_vmo_out(vmo_buf, out_offset, out_capacity, &encoded)?;
            Ok((written, info.id))
        }
        RequestPayload::BranchList {
            out_offset,
            out_capacity,
        } => {
            let branches = vfs.branch_list(client)?;
            let encoded = encode_branch_list(&branches).map_err(|_| VfsError::NoSpace)?;
            let written = write_vmo_out(vmo_buf, out_offset, out_capacity, &encoded)?;
            Ok((written, branches.len() as u64))
        }
        RequestPayload::BranchInfo {
            branch_id,
            out_offset,
            out_capacity,
        } => {
            let status = vfs.branch_info(client, branch_id)?;
            let encoded = encode_branch_status(&status).map_err(|_| VfsError::NoSpace)?;
            let written = write_vmo_out(vmo_buf, out_offset, out_capacity, &encoded)?;
            Ok((written, status.info.generation))
        }
        RequestPayload::BranchChanges {
            branch_id,
            out_offset,
            out_capacity,
        } => {
            let changes = vfs.branch_changes(client, branch_id)?;
            let encoded = encode_branch_changes(&changes).map_err(|_| VfsError::NoSpace)?;
            let written = write_vmo_out(vmo_buf, out_offset, out_capacity, &encoded)?;
            Ok((written, changes.len() as u64))
        }
        RequestPayload::BranchSeal { branch_id } => {
            let gen_id = vfs.branch_seal(client, branch_id)?;
            Ok((gen_id, 0))
        }
        RequestPayload::BranchUnseal { branch_id } => {
            vfs.branch_unseal(client, branch_id)?;
            Ok((0, 0))
        }
        RequestPayload::BranchMerge {
            branch_id,
            expected_generation,
            tick,
            out_offset,
            out_capacity,
        } => {
            let outcome = vfs.branch_merge(client, branch_id, expected_generation, tick)?;
            let tag = merge_outcome_tag(&outcome);
            let encoded = encode_merge_outcome(&outcome).map_err(|_| VfsError::NoSpace)?;
            let written = write_vmo_out(vmo_buf, out_offset, out_capacity, &encoded)?;
            Ok((written, tag))
        }
        RequestPayload::BranchRefresh {
            branch_id,
            tick,
            out_offset,
            out_capacity,
        } => {
            let outcome = vfs.branch_refresh(client, branch_id, tick)?;
            let tag = merge_outcome_tag(&outcome);
            let encoded = encode_merge_outcome(&outcome).map_err(|_| VfsError::NoSpace)?;
            let written = write_vmo_out(vmo_buf, out_offset, out_capacity, &encoded)?;
            Ok((written, tag))
        }
        RequestPayload::BranchUndo {
            branch_id,
            tick,
            out_offset,
            out_capacity,
        } => {
            let outcome = vfs.branch_undo(client, branch_id, tick)?;
            let tag = merge_outcome_tag(&outcome);
            let encoded = encode_merge_outcome(&outcome).map_err(|_| VfsError::NoSpace)?;
            let written = write_vmo_out(vmo_buf, out_offset, out_capacity, &encoded)?;
            Ok((written, tag))
        }
        RequestPayload::BranchDrop { branch_id } => {
            vfs.branch_drop(client, branch_id)?;
            Ok((0, 0))
        }
        _ => Err(VfsError::InvalidArg),
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::format;
    use alloc::vec;
    use rustic_rusticfs::{
        BranchState, ChangeKind, ConflictReason, MemoryBlockDevice, MergeOutcome, RusticFs,
    };
    use rustic_vfs::{
        CapabilityRoot, ClientId, Fd, MERGE_OUTCOME_APPLIED, MERGE_OUTCOME_CONFLICTS,
        MERGE_OUTCOME_HEAD_MOVED, OpenFlags, RequestPayload, RusticFsBackend, TmpFs, Vfs, VfsError,
        VfsReply, VfsRequest, VfsRights, decode_branch_changes, decode_branch_info,
        decode_branch_list, decode_branch_status, decode_merge_outcome,
    };

    use crate::server::{BOOTSTRAP_CLIENT, TMPFS_QUOTA_BYTES, dispatch_request};

    fn put(vmo: &mut [u8], off: usize, data: &[u8]) -> (u64, u64) {
        vmo[off..off + data.len()].copy_from_slice(data);
        (off as u64, data.len() as u64)
    }

    fn setup_vfs() -> Vfs {
        let dev = MemoryBlockDevice::new(1024);
        let fs = RusticFs::format(dev, 1024).unwrap();
        let mut vfs = Vfs::new();
        vfs.mount("/", Box::new(RusticFsBackend::new(fs))).unwrap();
        vfs.mount("/tmp", Box::new(TmpFs::new(TMPFS_QUOTA_BYTES)))
            .unwrap();
        vfs.register_client(
            BOOTSTRAP_CLIENT,
            CapabilityRoot::new("/", VfsRights::ALL).unwrap(),
        )
        .unwrap();
        vfs.mkdir(BOOTSTRAP_CLIENT, "/work", 1).unwrap();
        let fd = vfs
            .open_at_tick(
                BOOTSTRAP_CLIENT,
                "/work/doc.txt",
                OpenFlags::WRITE | OpenFlags::CREATE,
                2,
            )
            .unwrap();
        vfs.write(BOOTSTRAP_CLIENT, fd, b"v1-live", 2).unwrap();
        vfs.close(BOOTSTRAP_CLIENT, fd).unwrap();
        vfs
    }

    fn write_via_rpc(
        vfs: &mut Vfs,
        client: ClientId,
        vmo: &mut [u8],
        path: &str,
        data: &[u8],
        tick: u64,
    ) {
        let (po, pl) = put(vmo, 0, path.as_bytes());
        let open_r = dispatch_request(
            vfs,
            client,
            VfsRequest {
                request_id: 100,
                payload: RequestPayload::Open {
                    path_offset: po,
                    path_len: pl,
                    flags: OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE,
                },
            },
            Some(vmo),
        );
        assert_eq!(open_r.status, Ok(()));
        let fd = Fd(open_r.value0 as u32);
        let (doff, dlen) = put(vmo, 256, data);
        let wr = dispatch_request(
            vfs,
            client,
            VfsRequest {
                request_id: 101,
                payload: RequestPayload::Write {
                    fd,
                    vmo_offset: doff,
                    len: dlen,
                    tick,
                },
            },
            Some(vmo),
        );
        assert_eq!(wr, VfsReply::ok(101, data.len() as u64, 0));
        let cl = dispatch_request(
            vfs,
            client,
            VfsRequest {
                request_id: 102,
                payload: RequestPayload::Close { fd },
            },
            Some(vmo),
        );
        assert_eq!(cl, VfsReply::ok(102, 0, 0));
    }

    #[test]
    fn full_branch_rpc_lifecycle_conflicts_and_capability_denial() {
        let mut vfs = setup_vfs();
        let mut vmo = vec![0u8; 16 * 1024];

        // 1. BranchCreate `/work`
        let (so, sl) = put(&mut vmo, 0, b"/work");
        let cr = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 1,
                payload: RequestPayload::BranchCreate {
                    scope_offset: so,
                    scope_len: sl,
                    tick: 10,
                    out_offset: 1024,
                    out_capacity: 4096,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(cr.status, Ok(()));
        let info = decode_branch_info(&vmo[1024..1024 + cr.value0 as usize]).unwrap();
        let id = info.id;
        assert_eq!(cr.value1, id);
        assert_eq!(info.scope, "/work");
        assert_eq!(info.state, BranchState::Open);

        // Register a mission-confined agent and a read-only observer for capability tests.
        let agent = ClientId(10);
        let observer = ClientId(11);
        let non_admin = ClientId(12);
        vfs.register_client(
            agent,
            CapabilityRoot::new(
                &format!("/missions/{id}"),
                VfsRights::READ | VfsRights::WRITE | VfsRights::CREATE | VfsRights::DELETE,
            )
            .unwrap(),
        )
        .unwrap();
        vfs.register_client(
            observer,
            CapabilityRoot::new("/", VfsRights::READ | VfsRights::SNAPSHOT).unwrap(),
        )
        .unwrap();
        vfs.register_client(
            non_admin,
            CapabilityRoot::new(
                "/",
                VfsRights::READ | VfsRights::WRITE | VfsRights::CREATE | VfsRights::DELETE,
            )
            .unwrap(),
        )
        .unwrap();

        // 2. Agent writes inside `/missions/<id>` via normal VFS RPCs.
        write_via_rpc(
            &mut vfs,
            agent,
            &mut vmo,
            &format!("/missions/{id}/doc.txt"),
            b"v2-branch",
            11,
        );
        write_via_rpc(
            &mut vfs,
            agent,
            &mut vmo,
            &format!("/missions/{id}/extra.txt"),
            b"branch-extra",
            12,
        );

        // 3. BranchList & BranchInfo & BranchChanges work for root & observer, denied for agent & non_admin.
        let list_r = dispatch_request(
            &mut vfs,
            observer,
            VfsRequest {
                request_id: 2,
                payload: RequestPayload::BranchList {
                    out_offset: 1024,
                    out_capacity: 4096,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(list_r.status, Ok(()));
        assert_eq!(list_r.value1, 1);
        let listed = decode_branch_list(&vmo[1024..1024 + list_r.value0 as usize]).unwrap();
        assert_eq!(listed[0].id, id);

        let info_r = dispatch_request(
            &mut vfs,
            observer,
            VfsRequest {
                request_id: 3,
                payload: RequestPayload::BranchInfo {
                    branch_id: id,
                    out_offset: 1024,
                    out_capacity: 4096,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(info_r.status, Ok(()));
        let status = decode_branch_status(&vmo[1024..1024 + info_r.value0 as usize]).unwrap();
        assert_eq!(status.info.id, id);
        assert!(status.usage.own_blocks > 0);

        let ch_r = dispatch_request(
            &mut vfs,
            observer,
            VfsRequest {
                request_id: 4,
                payload: RequestPayload::BranchChanges {
                    branch_id: id,
                    out_offset: 1024,
                    out_capacity: 4096,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(ch_r.status, Ok(()));
        assert_eq!(ch_r.value1, 2);
        let changes = decode_branch_changes(&vmo[1024..1024 + ch_r.value0 as usize]).unwrap();
        assert!(
            changes
                .iter()
                .any(|c| c.path == "/work/doc.txt" && c.kind == ChangeKind::Modified)
        );
        assert!(
            changes
                .iter()
                .any(|c| c.path == "/work/extra.txt" && c.kind == ChangeKind::Added)
        );

        // Capability denial: agent, observer, and non_admin cannot mutate branch lifecycle;
        // agent and non_admin cannot list/inspect branches.
        assert_eq!(
            dispatch_request(
                &mut vfs,
                agent,
                VfsRequest {
                    request_id: 5,
                    payload: RequestPayload::BranchList {
                        out_offset: 1024,
                        out_capacity: 4096,
                    },
                },
                Some(&mut vmo),
            ),
            VfsReply::err(5, VfsError::Denied)
        );
        assert_eq!(
            dispatch_request(
                &mut vfs,
                non_admin,
                VfsRequest {
                    request_id: 6,
                    payload: RequestPayload::BranchInfo {
                        branch_id: id,
                        out_offset: 1024,
                        out_capacity: 4096,
                    },
                },
                Some(&mut vmo),
            ),
            VfsReply::err(6, VfsError::Denied)
        );
        for unauthorized in [agent, observer, non_admin] {
            let (so, sl) = put(&mut vmo, 0, b"/work");
            for payload in [
                RequestPayload::BranchCreate {
                    scope_offset: so,
                    scope_len: sl,
                    tick: 15,
                    out_offset: 1024,
                    out_capacity: 4096,
                },
                RequestPayload::BranchSeal { branch_id: id },
                RequestPayload::BranchUnseal { branch_id: id },
                RequestPayload::BranchMerge {
                    branch_id: id,
                    expected_generation: status.info.generation,
                    tick: 15,
                    out_offset: 1024,
                    out_capacity: 4096,
                },
                RequestPayload::BranchRefresh {
                    branch_id: id,
                    tick: 15,
                    out_offset: 1024,
                    out_capacity: 4096,
                },
                RequestPayload::BranchUndo {
                    branch_id: id,
                    tick: 15,
                    out_offset: 1024,
                    out_capacity: 4096,
                },
                RequestPayload::BranchDrop { branch_id: id },
            ] {
                assert_eq!(
                    dispatch_request(
                        &mut vfs,
                        unauthorized,
                        VfsRequest {
                            request_id: 7,
                            payload,
                        },
                        Some(&mut vmo),
                    ),
                    VfsReply::err(7, VfsError::Denied)
                );
            }
        }

        // 4. BranchSeal + stale-generation HeadMoved check + BranchUnseal.
        let seal_r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 10,
                payload: RequestPayload::BranchSeal { branch_id: id },
            },
            Some(&mut vmo),
        );
        assert_eq!(seal_r.status, Ok(()));
        let sealed_gen = seal_r.value0;

        let stale_merge = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 11,
                payload: RequestPayload::BranchMerge {
                    branch_id: id,
                    expected_generation: sealed_gen.saturating_sub(1),
                    tick: 20,
                    out_offset: 1024,
                    out_capacity: 4096,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(stale_merge.status, Ok(()));
        assert_eq!(stale_merge.value1, MERGE_OUTCOME_HEAD_MOVED);
        assert_eq!(
            decode_merge_outcome(&vmo[1024..1024 + stale_merge.value0 as usize]).unwrap(),
            MergeOutcome::HeadMoved {
                generation: sealed_gen
            }
        );

        // 5. Concurrent live edit creates a merge Conflict, then Unseal + Refresh settles it!
        write_via_rpc(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            &mut vmo,
            "/work/doc.txt",
            b"v2-live-conflict",
            21,
        );
        let conflict_merge = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 12,
                payload: RequestPayload::BranchMerge {
                    branch_id: id,
                    expected_generation: sealed_gen,
                    tick: 22,
                    out_offset: 1024,
                    out_capacity: 4096,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(conflict_merge.status, Ok(()));
        assert_eq!(conflict_merge.value1, MERGE_OUTCOME_CONFLICTS);
        let MergeOutcome::Conflicts(conflicts) =
            decode_merge_outcome(&vmo[1024..1024 + conflict_merge.value0 as usize]).unwrap()
        else {
            panic!("expected Conflicts");
        };
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].path, "/work/doc.txt");
        assert_eq!(conflicts[0].reason, ConflictReason::BothChanged);

        // Unseal -> Refresh -> Seal -> Merge succeeds cleanly!
        assert_eq!(
            dispatch_request(
                &mut vfs,
                BOOTSTRAP_CLIENT,
                VfsRequest {
                    request_id: 13,
                    payload: RequestPayload::BranchUnseal { branch_id: id },
                },
                Some(&mut vmo),
            ),
            VfsReply::ok(13, 0, 0)
        );
        let refresh_r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 14,
                payload: RequestPayload::BranchRefresh {
                    branch_id: id,
                    tick: 23,
                    out_offset: 1024,
                    out_capacity: 4096,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(refresh_r.status, Ok(()));
        assert_eq!(refresh_r.value1, MERGE_OUTCOME_APPLIED);
        let MergeOutcome::Applied {
            generation: refreshed_gen,
            settled,
        } = decode_merge_outcome(&vmo[1024..1024 + refresh_r.value0 as usize]).unwrap()
        else {
            panic!("expected Applied from refresh");
        };
        assert_eq!(settled.len(), 1);
        assert_eq!(settled[0].path, "/work/doc.txt");

        let seal2 = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 15,
                payload: RequestPayload::BranchSeal { branch_id: id },
            },
            Some(&mut vmo),
        );
        assert_eq!(seal2, VfsReply::ok(15, refreshed_gen, 0));

        let merge_ok = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 16,
                payload: RequestPayload::BranchMerge {
                    branch_id: id,
                    expected_generation: refreshed_gen,
                    tick: 24,
                    out_offset: 1024,
                    out_capacity: 4096,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(merge_ok.status, Ok(()));
        assert_eq!(merge_ok.value1, MERGE_OUTCOME_APPLIED);
        assert!(matches!(
            decode_merge_outcome(&vmo[1024..1024 + merge_ok.value0 as usize]).unwrap(),
            MergeOutcome::Applied { .. }
        ));
        assert_eq!(
            vfs.stat(BOOTSTRAP_CLIENT, "/work/extra.txt").unwrap().size,
            12
        );

        // 6. BranchUndo reverts the merge atomically and drops the branch.
        let undo_r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 17,
                payload: RequestPayload::BranchUndo {
                    branch_id: id,
                    tick: 25,
                    out_offset: 1024,
                    out_capacity: 4096,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(undo_r.status, Ok(()));
        assert_eq!(undo_r.value1, MERGE_OUTCOME_APPLIED);
        assert_eq!(
            vfs.stat(BOOTSTRAP_CLIENT, "/work/extra.txt"),
            Err(VfsError::NotFound)
        );
        assert_eq!(
            vfs.stat(BOOTSTRAP_CLIENT, "/work/doc.txt").unwrap().size,
            16
        );

        // 7. Create a second branch and drop it via BranchDrop.
        let (so, sl) = put(&mut vmo, 0, b"/work");
        let cr2 = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 18,
                payload: RequestPayload::BranchCreate {
                    scope_offset: so,
                    scope_len: sl,
                    tick: 26,
                    out_offset: 1024,
                    out_capacity: 4096,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(cr2.status, Ok(()));
        let id2 = cr2.value1;
        assert_eq!(
            dispatch_request(
                &mut vfs,
                BOOTSTRAP_CLIENT,
                VfsRequest {
                    request_id: 19,
                    payload: RequestPayload::BranchDrop { branch_id: id2 },
                },
                Some(&mut vmo),
            ),
            VfsReply::ok(19, 0, 0)
        );
        let list_after = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 20,
                payload: RequestPayload::BranchList {
                    out_offset: 1024,
                    out_capacity: 4096,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(list_after.status, Ok(()));
        assert_eq!(list_after.value1, 0);
    }
}
