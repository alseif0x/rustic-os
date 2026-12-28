// SPDX-License-Identifier: Apache-2.0
//! `RBus` binary wire dispatcher and isolated Ring-3 IPC broker event loop.

use core::ops::Range;

use rustic_rbus::{
    CallRequest, GrantId, GrantIssuePayload, RBusError, RBusReply, RBusRequest, RBusRequestPayload,
    SubjectId,
};

use crate::engine::{BrokerEngine, BrokerFs, CallerContext, MAX_AUDIT_TAIL_LIMIT};

/// Maximum simultaneous IPC clients served by `rbus-broker` (aligned with kernel `WAIT_SET`).
pub const MAX_CLIENTS: usize = rustic_sdk::abi::runtime::MAX_WAIT_HANDLES;

fn vmo_range(vmo_len: usize, offset: u64, len: u64) -> Result<Range<usize>, RBusError> {
    let start = usize::try_from(offset).map_err(|_| RBusError::Invalid)?;
    let count = usize::try_from(len).map_err(|_| RBusError::Invalid)?;
    let end = start.checked_add(count).ok_or(RBusError::Invalid)?;
    if end > vmo_len {
        return Err(RBusError::Invalid);
    }
    Ok(start..end)
}

fn read_vmo_bytes(vmo: Option<&[u8]>, offset: u64, len: u64) -> Result<&[u8], RBusError> {
    let bytes = vmo.ok_or(RBusError::Invalid)?;
    let range = vmo_range(bytes.len(), offset, len)?;
    Ok(&bytes[range])
}

fn write_vmo_out(
    vmo: Option<&mut [u8]>,
    out_offset: u64,
    out_capacity: u64,
    encoded: &[u8],
) -> Result<u64, RBusError> {
    let bytes = vmo.ok_or(RBusError::Invalid)?;
    let cap_range = vmo_range(bytes.len(), out_offset, out_capacity)?;
    if encoded.len() > cap_range.len() {
        return Err(RBusError::TooLarge);
    }
    let start = cap_range.start;
    bytes[start..start + encoded.len()].copy_from_slice(encoded);
    Ok(encoded.len() as u64)
}

/// Dispatches all per-client `RBus` wire operations (excluding session-control
/// `AttachVmo` and `RegisterClient`) against `engine` and the caller's attached VMO.
///
/// `now_tick` is the broker's own clock. The `tick` carried by the wire payloads is chosen by
/// the client, so it never decides grant or ticket expiry nor an audit timestamp.
pub fn dispatch_request<F: BrokerFs>(
    engine: &mut BrokerEngine<F>,
    caller: CallerContext,
    request: RBusRequest,
    now_tick: u64,
    vmo_buf: Option<&mut [u8]>,
) -> RBusReply {
    let req_id = request.request_id;
    match request.payload {
        RBusRequestPayload::AttachVmo { .. } => RBusReply::err(req_id, RBusError::Invalid, 0),
        RBusRequestPayload::RegisterClient { .. } => RBusReply::err(req_id, RBusError::Denied, 0),
        RBusRequestPayload::State { .. } | RBusRequestPayload::Events { .. } => {
            RBusReply::err(req_id, RBusError::Unsupported, 0)
        }
        RBusRequestPayload::List {
            out_offset,
            out_capacity,
        } => match engine.handle_list() {
            Ok((encoded, count)) => {
                match write_vmo_out(vmo_buf, out_offset, out_capacity, &encoded) {
                    Ok(written) => RBusReply::ok(req_id, written, count, 0, 0),
                    Err(err) => RBusReply::err(req_id, err, 0),
                }
            }
            Err(err) => RBusReply::err(req_id, err, 0),
        },
        RBusRequestPayload::Describe {
            name_offset,
            name_len,
            out_offset,
            out_capacity,
        } => {
            let service = match read_vmo_bytes(vmo_buf.as_deref(), name_offset, name_len)
                .and_then(|raw| core::str::from_utf8(raw).map_err(|_| RBusError::ParseError))
            {
                Ok(name) if !name.is_empty() => alloc::string::String::from(name),
                Ok(_) => return RBusReply::err(req_id, RBusError::Invalid, 0),
                Err(err) => return RBusReply::err(req_id, err, 0),
            };
            match engine.handle_describe(&service) {
                Ok(encoded) => match write_vmo_out(vmo_buf, out_offset, out_capacity, &encoded) {
                    Ok(written) => RBusReply::ok(req_id, written, 0, 0, 0),
                    Err(err) => RBusReply::err(req_id, err, 0),
                },
                Err(err) => RBusReply::err(req_id, err, 0),
            }
        }
        RBusRequestPayload::Call {
            req_offset,
            req_len,
            out_offset,
            out_capacity,
            tick: _,
        } => {
            let call_req = match read_vmo_bytes(vmo_buf.as_deref(), req_offset, req_len)
                .and_then(CallRequest::decode)
            {
                Ok(req) => req,
                Err(err) => return RBusReply::err(req_id, err, 0),
            };
            let call_resp = engine.handle_call(caller, &call_req, now_tick);
            let audit_seq = call_resp.audit_seq;
            let encoded = match call_resp.encode() {
                Ok(bytes) => bytes,
                Err(err) => return RBusReply::err(req_id, err, audit_seq),
            };
            match write_vmo_out(vmo_buf, out_offset, out_capacity, &encoded) {
                Ok(written) => RBusReply::ok(req_id, written, 0, 0, audit_seq),
                Err(err) => RBusReply::err(req_id, err, audit_seq),
            }
        }
        RBusRequestPayload::GrantIssue {
            req_offset,
            req_len,
            tick: _,
        } => {
            let payload = match read_vmo_bytes(vmo_buf.as_deref(), req_offset, req_len)
                .and_then(GrantIssuePayload::decode)
            {
                Ok(p) => p,
                Err(err) => return RBusReply::err(req_id, err, 0),
            };
            match engine.handle_grant_issue(caller, payload, now_tick) {
                Ok((id, audit_seq)) => RBusReply::ok(req_id, 0, id.raw(), 0, audit_seq),
                Err((err, audit_seq)) => RBusReply::err(req_id, err, audit_seq),
            }
        }
        RBusRequestPayload::GrantRevoke { grant_id, tick: _ } => {
            match engine.handle_grant_revoke(caller, GrantId(grant_id), now_tick) {
                Ok(audit_seq) => RBusReply::ok(req_id, 0, 0, 0, audit_seq),
                Err((err, audit_seq)) => RBusReply::err(req_id, err, audit_seq),
            }
        }
        RBusRequestPayload::RevokeSubject {
            boot_gen,
            pid,
            tick: _,
        } => match engine.handle_revoke_subject(caller, SubjectId::new(boot_gen, pid), now_tick) {
            Ok((revoked_count, audit_seq)) => RBusReply::ok(req_id, 0, revoked_count, 0, audit_seq),
            Err((err, audit_seq)) => RBusReply::err(req_id, err, audit_seq),
        },
        RBusRequestPayload::GrantList {
            out_offset,
            out_capacity,
        } => match engine.handle_grant_list(caller) {
            Ok((encoded, count)) => {
                match write_vmo_out(vmo_buf, out_offset, out_capacity, &encoded) {
                    Ok(written) => RBusReply::ok(req_id, written, count, 0, 0),
                    Err(err) => RBusReply::err(req_id, err, 0),
                }
            }
            Err(err) => RBusReply::err(req_id, err, 0),
        },
        RBusRequestPayload::AuditTail {
            max_entries,
            out_offset,
            out_capacity,
        } => {
            let limit = usize::try_from(max_entries)
                .unwrap_or(MAX_AUDIT_TAIL_LIMIT)
                .min(MAX_AUDIT_TAIL_LIMIT);
            match engine.handle_audit_tail(caller, limit) {
                Ok((encoded, count)) => {
                    match write_vmo_out(vmo_buf, out_offset, out_capacity, &encoded) {
                        Ok(written) => RBusReply::ok(req_id, written, count, 0, 0),
                        Err(err) => RBusReply::err(req_id, err, 0),
                    }
                }
                Err(err) => RBusReply::err(req_id, err, 0),
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use crate::audio_client::AudioDriverClient;
    use crate::driver_vm_client::DriverVmClient;
    use crate::engine::BOOT_GEN;
    use crate::llm_client::VsockLlmClient;
    use crate::net_client::NetSrvClient;
    use crate::ui_client::CompositorClient;
    use alloc::{boxed::Box, string::String, vec, vec::Vec};
    use rustic_rbus::{AuditOutcome, CallResponse, Value};
    use rustic_sdk::{
        abi::{ipc as ipc_abi, runtime as rt_abi},
        ipc::{Endpoint, Message},
        runtime as sdk_runtime,
        vfs::{
            BranchId, BranchInfo, BranchStatus, Change, DiffEntry, DirEntry, MergeOutcome,
            SnapshotInfo, Stat, VfsClient, VfsError,
        },
        vmo::{Vmo, VmoMapping},
    };

    use super::MAX_CLIENTS;
    const POLL_TIMEOUT_TICKS: u64 = 50;
    const SEND_TIMEOUT_TICKS: u64 = 200;

    struct VfsClientFs(VfsClient);

    impl BrokerFs for VfsClientFs {
        fn read_file(&mut self, path: &str) -> Result<Vec<u8>, VfsError> {
            self.0.read_to_vec(path)
        }

        fn write_file(&mut self, path: &str, data: &[u8], append: bool) -> Result<(), VfsError> {
            self.0.write_all(path, data, append)
        }

        fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
            self.0.readdir(path)
        }

        fn stat(&mut self, path: &str) -> Result<Stat, VfsError> {
            self.0.stat(path)
        }

        fn mkdir(&mut self, path: &str) -> Result<u64, VfsError> {
            self.0.mkdir(path)
        }

        fn unlink(&mut self, path: &str) -> Result<(), VfsError> {
            self.0.unlink(path)
        }

        fn rmdir(&mut self, path: &str) -> Result<(), VfsError> {
            self.0.rmdir(path)
        }

        fn rename(&mut self, old: &str, new: &str) -> Result<(), VfsError> {
            self.0.rename(old, new)
        }

        fn sync_path(&mut self, path: &str) -> Result<(), VfsError> {
            self.0.sync_path(path)
        }

        fn snap_create(&mut self, path: &str, name: &str) -> Result<(u64, u64), VfsError> {
            self.0.snap_create(path, name)
        }

        fn snap_list(&mut self, path: &str) -> Result<Vec<SnapshotInfo>, VfsError> {
            self.0.snap_list(path)
        }

        fn snap_diff(
            &mut self,
            path: &str,
            from: Option<&str>,
            to: Option<&str>,
        ) -> Result<Vec<DiffEntry>, VfsError> {
            self.0.snap_diff(path, from, to)
        }

        fn snap_rollback(&mut self, path: &str, name: &str) -> Result<(), VfsError> {
            self.0.snap_rollback(path, name)
        }

        fn snap_delete(&mut self, path: &str, name: &str) -> Result<(), VfsError> {
            self.0.snap_delete(path, name)
        }

        fn vault_unlock(&mut self, passphrase: &str) -> Result<(bool, u64), VfsError> {
            self.0.vault_unlock(passphrase)
        }

        fn vault_lock(&mut self) -> Result<u64, VfsError> {
            self.0.vault_lock()
        }

        fn vault_status(&mut self) -> Result<(bool, bool, u64), VfsError> {
            self.0.vault_status()
        }

        fn branch_create(&mut self, scope: &str) -> Result<BranchInfo, VfsError> {
            self.0.branch_create(scope)
        }

        fn branch_list(&mut self) -> Result<Vec<BranchInfo>, VfsError> {
            self.0.branch_list()
        }

        fn branch_info(&mut self, branch_id: BranchId) -> Result<BranchStatus, VfsError> {
            self.0.branch_info(branch_id)
        }

        fn branch_changes(&mut self, branch_id: BranchId) -> Result<Vec<Change>, VfsError> {
            self.0.branch_changes(branch_id)
        }

        fn branch_seal(&mut self, branch_id: BranchId) -> Result<u64, VfsError> {
            self.0.branch_seal(branch_id)
        }

        fn branch_unseal(&mut self, branch_id: BranchId) -> Result<(), VfsError> {
            self.0.branch_unseal(branch_id)
        }

        fn branch_merge(
            &mut self,
            branch_id: BranchId,
            expected_generation: u64,
        ) -> Result<MergeOutcome, VfsError> {
            self.0.branch_merge(branch_id, expected_generation)
        }

        fn branch_refresh(&mut self, branch_id: BranchId) -> Result<MergeOutcome, VfsError> {
            self.0.branch_refresh(branch_id)
        }

        fn branch_undo(&mut self, branch_id: BranchId) -> Result<MergeOutcome, VfsError> {
            self.0.branch_undo(branch_id)
        }

        fn branch_drop(&mut self, branch_id: BranchId) -> Result<(), VfsError> {
            self.0.branch_drop(branch_id)
        }
    }

    struct AttachedVmo {
        vmo: Vmo,
        mapping: VmoMapping,
        active_bytes: usize,
    }

    impl AttachedVmo {
        fn detach(self) {
            let _ = self.mapping.unmap();
            let _ = self.vmo.close();
        }

        fn slice_mut(&mut self) -> Option<&mut [u8]> {
            let len = self.active_bytes;
            self.mapping
                .as_mut_slice()
                .and_then(|buf| buf.get_mut(..len))
        }
    }

    struct ClientSlot {
        is_primary: bool,
        is_admin: bool,
        boot_gen: u64,
        expected_pid: u64,
        endpoint: Endpoint,
        vmo: Option<AttachedVmo>,
    }

    impl ClientSlot {
        fn new(
            is_primary: bool,
            is_admin: bool,
            boot_gen: u64,
            expected_pid: u64,
            channel_token: u64,
        ) -> Self {
            Self {
                is_primary,
                is_admin,
                boot_gen,
                expected_pid,
                endpoint: Endpoint::from_bootstrap(channel_token),
                vmo: None,
            }
        }

        fn detach_vmo(&mut self) {
            if let Some(attached) = self.vmo.take() {
                attached.detach();
            }
        }

        fn attach_vmo(&mut self, request_id: u64, vmo_handle: u64, vmo_bytes: u64) -> RBusReply {
            self.detach_vmo();
            let vmo = Vmo::from_handle(vmo_handle);
            let Ok(mapping) = vmo.map(true) else {
                let _ = vmo.close();
                return RBusReply::err(request_id, RBusError::Invalid, 0);
            };
            let Ok(active_bytes) = usize::try_from(vmo_bytes) else {
                let _ = mapping.unmap();
                let _ = vmo.close();
                return RBusReply::err(request_id, RBusError::Invalid, 0);
            };
            if active_bytes == 0 || active_bytes > mapping.len() {
                let _ = mapping.unmap();
                let _ = vmo.close();
                return RBusReply::err(request_id, RBusError::Invalid, 0);
            }
            self.vmo = Some(AttachedVmo {
                vmo,
                mapping,
                active_bytes,
            });
            RBusReply::ok(request_id, 0, vmo_bytes, 0, 0)
        }

        fn send_reply(&self, correlation: u64, reply: RBusReply) -> Result<(), rustic_sdk::Error> {
            let wire = reply.encode();
            let message = Message::new(correlation, &wire)?;
            let deadline = sdk_runtime::clock().saturating_add(SEND_TIMEOUT_TICKS);
            loop {
                match self.endpoint.send(&message) {
                    Ok(()) => return Ok(()),
                    Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                        if sdk_runtime::clock() >= deadline {
                            return Err(rustic_sdk::Error::Protocol);
                        }
                        sdk_runtime::wait_set(&[self.endpoint.token()], 5)
                            .map_err(|_| rustic_sdk::Error::Protocol)?;
                    }
                    Err(err) => return Err(err),
                }
            }
        }

        fn close(mut self) {
            self.detach_vmo();
            let _ = self.endpoint.close();
        }
    }

    /// Entry point for the isolated Ring-3 `RBus` broker.
    ///
    /// Bootstrap arguments:
    /// - `vfs_channel`: IPC endpoint connected to `vfs-srv` (`VfsRights::ALL` on `"/"`)
    /// - `primary_admin_channel`: IPC endpoint connected to the primary admin (`supervisor`)
    /// - `primary_admin_pid`: expected kernel PID of the primary admin (`0` disables pinning)
    pub fn run(vfs_channel: u64, primary_admin_channel: u64, primary_admin_pid: u64) -> u64 {
        if vfs_channel == 0 || primary_admin_channel == 0 {
            if vfs_channel != 0 {
                let _ = Endpoint::from_bootstrap(vfs_channel).close();
            }
            if primary_admin_channel != 0 {
                let _ = Endpoint::from_bootstrap(primary_admin_channel).close();
            }
            return 1;
        }

        let primary = ClientSlot::new(
            true,
            true,
            BOOT_GEN,
            primary_admin_pid,
            primary_admin_channel,
        );
        let Ok(vfs_client) = VfsClient::connect(vfs_channel) else {
            primary.close();
            return 2;
        };

        let mut engine = BrokerEngine::new(VfsClientFs(vfs_client));
        let mut clients: Vec<ClientSlot> = Vec::with_capacity(MAX_CLIENTS);
        clients.push(primary);
        let mut tokens: Vec<u64> = Vec::with_capacity(MAX_CLIENTS);

        loop {
            let mut idx = 0usize;
            let mut primary_closed = false;
            let mut made_progress = false;

            while idx < clients.len() {
                let msg = match clients[idx].endpoint.receive() {
                    Ok(message) => message,
                    Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                        idx += 1;
                        continue;
                    }
                    Err(_) => {
                        made_progress = true;
                        if clients[idx].is_primary {
                            primary_closed = true;
                            break;
                        }
                        drop_client(&mut engine, &mut clients, idx);
                        continue;
                    }
                };

                made_progress = true;
                let correlation = msg.correlation();
                let sender_pid = msg.sender();
                let sender_ok = if clients[idx].is_primary {
                    clients[idx].expected_pid == 0 || sender_pid == clients[idx].expected_pid
                } else {
                    sender_pid != 0 && sender_pid == clients[idx].expected_pid
                };

                let now_tick = sdk_runtime::clock();
                let reply = if !sender_ok {
                    RBusReply::err(0, RBusError::Denied, 0)
                } else {
                    let caller = CallerContext {
                        subject: SubjectId::new(clients[idx].boot_gen, sender_pid),
                        is_admin: clients[idx].is_admin,
                    };
                    if clients[idx].is_primary {
                        // The primary slot is inherited at start-up, never registered.
                        engine.note_admin_client(sender_pid);
                    }
                    match RBusRequest::decode(msg.payload()) {
                        Ok(request) => match request.payload {
                            RBusRequestPayload::AttachVmo {
                                vmo_handle,
                                vmo_bytes,
                            } => clients[idx].attach_vmo(request.request_id, vmo_handle, vmo_bytes),
                            RBusRequestPayload::RegisterClient {
                                endpoint_token,
                                boot_gen,
                                pid,
                                is_admin,
                            } => {
                                if !caller.is_admin {
                                    let seq = engine.record_client_registration(
                                        caller, pid, is_admin, false, now_tick,
                                    );
                                    RBusReply::err(request.request_id, RBusError::Denied, seq)
                                } else if endpoint_token == 0
                                    || pid == 0
                                    || clients
                                        .iter()
                                        .any(|slot| slot.endpoint.token() == endpoint_token)
                                {
                                    RBusReply::err(request.request_id, RBusError::Invalid, 0)
                                } else if clients.len() >= MAX_CLIENTS {
                                    RBusReply::err(request.request_id, RBusError::Full, 0)
                                } else {
                                    let effective_gen =
                                        if boot_gen == 0 { BOOT_GEN } else { boot_gen };
                                    clients.push(ClientSlot::new(
                                        false,
                                        is_admin,
                                        effective_gen,
                                        pid,
                                        endpoint_token,
                                    ));
                                    let seq = engine.record_client_registration(
                                        caller, pid, is_admin, true, now_tick,
                                    );
                                    RBusReply::ok(request.request_id, 0, pid, 0, seq)
                                }
                            }
                            RBusRequestPayload::Call {
                                req_offset,
                                req_len,
                                out_offset,
                                out_capacity,
                                tick: _,
                            } => {
                                let vmo_slice =
                                    clients[idx].vmo.as_mut().and_then(AttachedVmo::slice_mut);
                                handle_guest_call(
                                    &mut engine,
                                    caller,
                                    request.request_id,
                                    req_offset,
                                    req_len,
                                    out_offset,
                                    out_capacity,
                                    now_tick,
                                    vmo_slice,
                                )
                            }
                            _ => {
                                let vmo_slice =
                                    clients[idx].vmo.as_mut().and_then(AttachedVmo::slice_mut);
                                dispatch_request(&mut engine, caller, request, now_tick, vmo_slice)
                            }
                        },
                        Err(err) => RBusReply::err(0, err, 0),
                    }
                };

                if clients[idx].send_reply(correlation, reply).is_err() {
                    if clients[idx].is_primary {
                        primary_closed = true;
                        break;
                    }
                    drop_client(&mut engine, &mut clients, idx);
                    continue;
                }
                idx += 1;
            }

            if primary_closed {
                break;
            }

            if !made_progress {
                tokens.clear();
                for slot in &clients {
                    tokens.push(slot.endpoint.token());
                }
                match sdk_runtime::wait_set(&tokens, POLL_TIMEOUT_TICKS) {
                    Ok(()) | Err(rt_abi::Error::Closed) => {}
                    Err(_) => break,
                }
            }
        }

        // Clean reverse-order teardown: close all non-primary client VMOs & endpoints
        // first (signaling `Closed` to `mcp-adapter` and `shell`), then detach primary VMO,
        // drop `VfsClient` (closing the VFS transfer VMO & endpoint), and close primary.
        while clients.len() > 1 {
            if let Some(slot) = clients.pop() {
                slot.close();
            }
        }
        if let Some(mut primary) = clients.pop() {
            primary.detach_vmo();
            drop(engine);
            primary.close();
        } else {
            drop(engine);
        }
        0
    }

    /// Closes one client slot and, with its last connection gone, ends what was bound to it.
    fn drop_client<F: BrokerFs>(
        engine: &mut BrokerEngine<F>,
        clients: &mut Vec<ClientSlot>,
        idx: usize,
    ) {
        let removed = clients.swap_remove(idx);
        let subject = SubjectId::new(removed.boot_gen, removed.expected_pid);
        removed.close();
        let remaining = clients
            .iter()
            .map(|slot| SubjectId::new(slot.boot_gen, slot.expected_pid));
        engine.connection_closed(subject, remaining);
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_guest_call<F: BrokerFs>(
        engine: &mut BrokerEngine<F>,
        caller: CallerContext,
        req_id: u64,
        req_offset: u64,
        req_len: u64,
        out_offset: u64,
        out_capacity: u64,
        tick: u64,
        vmo_buf: Option<&mut [u8]>,
    ) -> RBusReply {
        let call_req = match read_vmo_bytes(vmo_buf.as_deref(), req_offset, req_len)
            .and_then(CallRequest::decode)
        {
            Ok(req) => req,
            Err(err) => return RBusReply::err(req_id, err, 0),
        };

        let call_resp = if call_req.service == "broker" && call_req.action == "attach_net" {
            handle_attach_net(engine, caller, &call_req, tick)
        } else if call_req.service == "broker" && call_req.action == "attach_ui" {
            handle_attach_ui(engine, caller, &call_req, tick)
        } else if call_req.service == "broker" && call_req.action == "attach_audio" {
            handle_attach_audio(engine, caller, &call_req, tick)
        } else if call_req.service == "broker" && call_req.action == "attach_llm" {
            handle_attach_llm(engine, caller, &call_req, tick)
        } else if call_req.service == "broker" && call_req.action == "attach_driver_vm" {
            handle_attach_driver_vm(engine, caller, &call_req, tick)
        } else {
            engine.handle_call(caller, &call_req, tick)
        };

        let audit_seq = call_resp.audit_seq;
        let encoded = match call_resp.encode() {
            Ok(bytes) => bytes,
            Err(err) => return RBusReply::err(req_id, err, audit_seq),
        };
        match write_vmo_out(vmo_buf, out_offset, out_capacity, &encoded) {
            Ok(written) => RBusReply::ok(req_id, written, 0, 0, audit_seq),
            Err(err) => RBusReply::err(req_id, err, audit_seq),
        }
    }

    fn handle_attach_net<F: BrokerFs>(
        engine: &mut BrokerEngine<F>,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> CallResponse {
        if !caller.is_admin {
            let audit_seq =
                engine.record_net_attach(caller, AuditOutcome::Denied, "admin_required", tick);
            return CallResponse {
                status: Err(RBusError::Denied),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("error"),
                    Value::Str(String::from("admin_required")),
                )]),
                audit_seq,
            };
        }

        let Some(endpoint_token) = req.arg("endpoint").and_then(Value::as_u64) else {
            let audit_seq =
                engine.record_net_attach(caller, AuditOutcome::Error, "missing_endpoint", tick);
            return CallResponse {
                status: Err(RBusError::Invalid),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("error"),
                    Value::Str(String::from("missing_endpoint")),
                )]),
                audit_seq,
            };
        };
        let expected_pid = req.arg("pid").and_then(Value::as_u64).unwrap_or(0);

        match NetSrvClient::connect(endpoint_token, expected_pid) {
            Ok(client) => {
                engine.attach_net(Box::new(client));
                let audit_seq =
                    engine.record_net_attach(caller, AuditOutcome::Allowed, "attached", tick);
                CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("attached"), Value::Bool(true))]),
                    audit_seq,
                }
            }
            Err(err) => {
                let audit_seq = engine.record_net_attach(
                    caller,
                    AuditOutcome::from_error(err.rbus_error),
                    err.detail,
                    tick,
                );
                CallResponse {
                    status: Err(err.rbus_error),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("error"),
                        Value::Str(String::from(err.detail)),
                    )]),
                    audit_seq,
                }
            }
        }
    }

    fn handle_attach_ui<F: BrokerFs>(
        engine: &mut BrokerEngine<F>,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> CallResponse {
        if !caller.is_admin {
            let audit_seq =
                engine.record_ui_attach(caller, AuditOutcome::Denied, "admin_required", tick);
            return CallResponse {
                status: Err(RBusError::Denied),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("error"),
                    Value::Str(String::from("admin_required")),
                )]),
                audit_seq,
            };
        }

        let Some(endpoint_token) = req.arg("endpoint").and_then(Value::as_u64) else {
            let audit_seq =
                engine.record_ui_attach(caller, AuditOutcome::Error, "missing_endpoint", tick);
            return CallResponse {
                status: Err(RBusError::Invalid),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("error"),
                    Value::Str(String::from("missing_endpoint")),
                )]),
                audit_seq,
            };
        };
        let expected_pid = req.arg("pid").and_then(Value::as_u64).unwrap_or(0);

        match CompositorClient::connect(endpoint_token, expected_pid) {
            Ok(client) => {
                engine.attach_ui(Box::new(client));
                let audit_seq =
                    engine.record_ui_attach(caller, AuditOutcome::Allowed, "attached", tick);
                CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("attached"), Value::Bool(true))]),
                    audit_seq,
                }
            }
            Err(err) => {
                let audit_seq = engine.record_ui_attach(
                    caller,
                    AuditOutcome::from_error(err.rbus_error),
                    err.detail,
                    tick,
                );
                CallResponse {
                    status: Err(err.rbus_error),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("error"),
                        Value::Str(String::from(err.detail)),
                    )]),
                    audit_seq,
                }
            }
        }
    }

    fn handle_attach_audio<F: BrokerFs>(
        engine: &mut BrokerEngine<F>,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> CallResponse {
        if !caller.is_admin {
            let audit_seq =
                engine.record_audio_attach(caller, AuditOutcome::Denied, "admin_required", tick);
            return CallResponse {
                status: Err(RBusError::Denied),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("error"),
                    Value::Str(String::from("admin_required")),
                )]),
                audit_seq,
            };
        }

        let Some(endpoint_token) = req.arg("endpoint").and_then(Value::as_u64) else {
            let audit_seq =
                engine.record_audio_attach(caller, AuditOutcome::Error, "missing_endpoint", tick);
            return CallResponse {
                status: Err(RBusError::Invalid),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("error"),
                    Value::Str(String::from("missing_endpoint")),
                )]),
                audit_seq,
            };
        };
        let expected_pid = req.arg("pid").and_then(Value::as_u64).unwrap_or(0);

        match AudioDriverClient::connect(endpoint_token, expected_pid) {
            Ok(client) => {
                engine.attach_audio(Box::new(client));
                let audit_seq =
                    engine.record_audio_attach(caller, AuditOutcome::Allowed, "attached", tick);
                CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("attached"), Value::Bool(true))]),
                    audit_seq,
                }
            }
            Err(err) => {
                let audit_seq = engine.record_audio_attach(
                    caller,
                    AuditOutcome::from_error(err.rbus_error),
                    err.detail,
                    tick,
                );
                CallResponse {
                    status: Err(err.rbus_error),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("error"),
                        Value::Str(String::from(err.detail)),
                    )]),
                    audit_seq,
                }
            }
        }
    }

    fn handle_attach_llm<F: BrokerFs>(
        engine: &mut BrokerEngine<F>,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> CallResponse {
        if !caller.is_admin {
            let audit_seq =
                engine.record_llm_attach(caller, AuditOutcome::Denied, "admin_required", tick);
            return CallResponse {
                status: Err(RBusError::Denied),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("error"),
                    Value::Str(String::from("admin_required")),
                )]),
                audit_seq,
            };
        }

        let Some(endpoint_token) = req.arg("endpoint").and_then(Value::as_u64) else {
            let audit_seq =
                engine.record_llm_attach(caller, AuditOutcome::Error, "missing_endpoint", tick);
            return CallResponse {
                status: Err(RBusError::Invalid),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("error"),
                    Value::Str(String::from("missing_endpoint")),
                )]),
                audit_seq,
            };
        };
        let expected_pid = req.arg("pid").and_then(Value::as_u64).unwrap_or(0);

        match VsockLlmClient::connect(endpoint_token, expected_pid) {
            Ok(client) => {
                engine.attach_llm(Box::new(client));
                let audit_seq =
                    engine.record_llm_attach(caller, AuditOutcome::Allowed, "attached", tick);
                CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("attached"), Value::Bool(true))]),
                    audit_seq,
                }
            }
            Err(err) => {
                let audit_seq = engine.record_llm_attach(
                    caller,
                    AuditOutcome::from_error(err.rbus_error),
                    err.detail,
                    tick,
                );
                CallResponse {
                    status: Err(err.rbus_error),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("error"),
                        Value::Str(String::from(err.detail)),
                    )]),
                    audit_seq,
                }
            }
        }
    }

    fn handle_attach_driver_vm<F: BrokerFs>(
        engine: &mut BrokerEngine<F>,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> CallResponse {
        if !caller.is_admin {
            let audit_seq = engine.record_driver_vm_attach(
                caller,
                AuditOutcome::Denied,
                "admin_required",
                tick,
            );
            return CallResponse {
                status: Err(RBusError::Denied),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("error"),
                    Value::Str(String::from("admin_required")),
                )]),
                audit_seq,
            };
        }

        let Some(endpoint_token) = req.arg("endpoint").and_then(Value::as_u64) else {
            let audit_seq = engine.record_driver_vm_attach(
                caller,
                AuditOutcome::Error,
                "missing_endpoint",
                tick,
            );
            return CallResponse {
                status: Err(RBusError::Invalid),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("error"),
                    Value::Str(String::from("missing_endpoint")),
                )]),
                audit_seq,
            };
        };
        let expected_pid = req.arg("pid").and_then(Value::as_u64).unwrap_or(0);

        match DriverVmClient::connect(endpoint_token, expected_pid) {
            Ok(client) => {
                engine.attach_driver_vm(Box::new(client));
                let audit_seq =
                    engine.record_driver_vm_attach(caller, AuditOutcome::Allowed, "attached", tick);
                CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("attached"), Value::Bool(true))]),
                    audit_seq,
                }
            }
            Err(err) => {
                let audit_seq = engine.record_driver_vm_attach(
                    caller,
                    AuditOutcome::from_error(err.rbus_error),
                    err.detail,
                    tick,
                );
                CallResponse {
                    status: Err(err.rbus_error),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("error"),
                        Value::Str(String::from(err.detail)),
                    )]),
                    audit_seq,
                }
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::run;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{BOOT_GEN, mock_fs::MockFs};
    use alloc::{string::String, vec};
    use rustic_rbus::{
        ActionMask, AutonomyMode, CallResponse, ConfirmationPolicy, ResourceScope, ServiceDesc,
        Value, decode_entries, decode_grant_records, decode_service_list,
    };

    const ADMIN: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 2),
        is_admin: true,
    };
    const AGENT: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 9),
        is_admin: false,
    };

    fn test_engine() -> BrokerEngine<MockFs> {
        let mut fs = MockFs::new();
        fs.seed_file("/work/alpha/doc.txt", b"initial alpha content\n");
        fs.seed_file("/work/beta/secret.txt", b"top secret beta\n");
        BrokerEngine::new(fs)
    }

    #[test]
    fn dispatches_wire_requests_over_shared_vmo() {
        let mut engine = test_engine();
        let mut vmo = vec![0u8; 65_536];

        // List services (non-admin discovery allowed).
        let list_reply = dispatch_request(
            &mut engine,
            AGENT,
            RBusRequest {
                request_id: 1,
                payload: RBusRequestPayload::List {
                    out_offset: 0,
                    out_capacity: vmo.len() as u64,
                },
            },
            100,
            Some(&mut vmo),
        );
        assert_eq!(list_reply.status, Ok(()));
        assert_eq!(list_reply.value0, 22);
        let services =
            decode_service_list(&vmo[..list_reply.bytes_written as usize]).expect("decode list");
        assert_eq!(
            services,
            vec![
                "vfs", "snap", "audit", "pkg", "net", "ui", "approval", "audio", "index", "llm",
                "workflow", "keyring", "session", "sys", "pty", "js", "mission", "ai", "ssh",
                "agent", "run", "apps"
            ]
        );

        // Describe "vfs".
        vmo[..3].copy_from_slice(b"vfs");
        let desc_reply = dispatch_request(
            &mut engine,
            AGENT,
            RBusRequest {
                request_id: 2,
                payload: RBusRequestPayload::Describe {
                    name_offset: 0,
                    name_len: 3,
                    out_offset: 256,
                    out_capacity: (vmo.len() - 256) as u64,
                },
            },
            100,
            Some(&mut vmo),
        );
        assert_eq!(desc_reply.status, Ok(()));
        let desc = ServiceDesc::decode(&vmo[256..256 + desc_reply.bytes_written as usize]).unwrap();
        assert_eq!(desc.name, "vfs");
        assert_eq!(desc.actions.len(), 14);

        // GrantIssue by admin.
        let grant_bytes = GrantIssuePayload {
            subject: AGENT.subject,
            scope: ResourceScope::workspace("/work/alpha").unwrap(),
            actions: ActionMask::READ | ActionMask::WRITE,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: Some(5000),
            snapshot_name: Some(String::from("wire-snap")),
        }
        .encode()
        .unwrap();
        vmo[..grant_bytes.len()].copy_from_slice(&grant_bytes);
        let grant_reply = dispatch_request(
            &mut engine,
            ADMIN,
            RBusRequest {
                request_id: 3,
                payload: RBusRequestPayload::GrantIssue {
                    req_offset: 0,
                    req_len: grant_bytes.len() as u64,
                    tick: 100,
                },
            },
            100,
            Some(&mut vmo),
        );
        assert_eq!(grant_reply.status, Ok(()));
        assert_eq!(grant_reply.value0, 1);

        // GrantList by admin vs denied for non-admin.
        let denied_list = dispatch_request(
            &mut engine,
            AGENT,
            RBusRequest {
                request_id: 4,
                payload: RBusRequestPayload::GrantList {
                    out_offset: 0,
                    out_capacity: vmo.len() as u64,
                },
            },
            100,
            Some(&mut vmo),
        );
        assert_eq!(denied_list.status, Err(RBusError::Denied));

        let admin_list = dispatch_request(
            &mut engine,
            ADMIN,
            RBusRequest {
                request_id: 5,
                payload: RBusRequestPayload::GrantList {
                    out_offset: 0,
                    out_capacity: vmo.len() as u64,
                },
            },
            100,
            Some(&mut vmo),
        );
        assert_eq!(admin_list.status, Ok(()));
        let grants = decode_grant_records(&vmo[..admin_list.bytes_written as usize]).unwrap();
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].snapshot_name.as_deref(), Some("wire-snap"));

        // Call vfs.read by agent over VMO.
        let call_bytes = CallRequest {
            service: String::from("vfs"),
            action: String::from("read"),
            resource: String::from("/work/alpha/doc.txt"),
            args: vec![(
                String::from("path"),
                Value::Str(String::from("/work/alpha/doc.txt")),
            )],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        }
        .encode()
        .unwrap();
        vmo[..call_bytes.len()].copy_from_slice(&call_bytes);
        let call_reply = dispatch_request(
            &mut engine,
            AGENT,
            RBusRequest {
                request_id: 6,
                payload: RBusRequestPayload::Call {
                    req_offset: 0,
                    req_len: call_bytes.len() as u64,
                    out_offset: 32_768,
                    out_capacity: 32_768,
                    tick: 101,
                },
            },
            100,
            Some(&mut vmo),
        );
        assert_eq!(call_reply.status, Ok(()));
        let resp =
            CallResponse::decode(&vmo[32_768..32_768 + call_reply.bytes_written as usize]).unwrap();
        assert_eq!(resp.status, Ok(()));
        assert_eq!(resp.new_version, Some(1));

        // RevokeSubject + AuditTail by admin.
        let revoke_reply = dispatch_request(
            &mut engine,
            ADMIN,
            RBusRequest {
                request_id: 7,
                payload: RBusRequestPayload::RevokeSubject {
                    boot_gen: BOOT_GEN,
                    pid: AGENT.subject.pid,
                    tick: 102,
                },
            },
            100,
            Some(&mut vmo),
        );
        assert_eq!(revoke_reply.status, Ok(()));
        assert_eq!(revoke_reply.value0, 1);

        let audit_reply = dispatch_request(
            &mut engine,
            ADMIN,
            RBusRequest {
                request_id: 8,
                payload: RBusRequestPayload::AuditTail {
                    max_entries: 10,
                    out_offset: 0,
                    out_capacity: vmo.len() as u64,
                },
            },
            100,
            Some(&mut vmo),
        );
        assert_eq!(audit_reply.status, Ok(()));
        let entries = decode_entries(&vmo[..audit_reply.bytes_written as usize]).unwrap();
        assert!(entries.len() >= 3);

        // Unsupported ops and missing VMO return explicit errors.
        let state_reply = dispatch_request(
            &mut engine,
            ADMIN,
            RBusRequest {
                request_id: 9,
                payload: RBusRequestPayload::State {
                    req_offset: 0,
                    req_len: 0,
                    out_offset: 0,
                    out_capacity: 0,
                    tick: 103,
                },
            },
            100,
            None,
        );
        assert_eq!(state_reply.status, Err(RBusError::Unsupported));

        let no_vmo_list = dispatch_request(
            &mut engine,
            ADMIN,
            RBusRequest {
                request_id: 10,
                payload: RBusRequestPayload::List {
                    out_offset: 0,
                    out_capacity: 64,
                },
            },
            100,
            None,
        );
        assert_eq!(no_vmo_list.status, Err(RBusError::Invalid));
    }

    #[test]
    fn client_supplied_ticks_do_not_move_broker_time() {
        let mut engine = test_engine();
        let mut vmo = vec![0u8; 65_536];
        let grant = GrantIssuePayload {
            subject: AGENT.subject,
            scope: ResourceScope::workspace("/work/alpha").unwrap(),
            actions: ActionMask::READ,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: Some(5000),
            snapshot_name: None,
        };
        engine.handle_grant_issue(ADMIN, grant, 100).unwrap();
        let read = CallRequest {
            service: String::from("vfs"),
            action: String::from("read"),
            resource: String::from("/work/alpha/doc.txt"),
            args: vec![(
                String::from("path"),
                Value::Str(String::from("/work/alpha/doc.txt")),
            )],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        }
        .encode()
        .unwrap();
        // (broker clock, tick claimed by the client, expected outcome)
        for (now, claimed, expected) in [
            (6000, 0, Err(RBusError::Expired)),
            (6000, 4000, Err(RBusError::Expired)),
            (4000, u64::MAX, Ok(())),
        ] {
            vmo[..read.len()].copy_from_slice(&read);
            let reply = dispatch_request(
                &mut engine,
                AGENT,
                RBusRequest {
                    request_id: 1,
                    payload: RBusRequestPayload::Call {
                        req_offset: 0,
                        req_len: read.len() as u64,
                        out_offset: 32_768,
                        out_capacity: 32_768,
                        tick: claimed,
                    },
                },
                now,
                Some(&mut vmo),
            );
            assert_eq!(reply.status, Ok(()));
            let resp =
                CallResponse::decode(&vmo[32_768..32_768 + reply.bytes_written as usize]).unwrap();
            assert_eq!(resp.status, expected, "now={now} claimed={claimed}");
            assert_eq!(engine.audit_log().entries().last().unwrap().tick, now);
        }
    }

    #[test]
    fn broker_client_capacity_supports_32_wait_handles() {
        assert_eq!(MAX_CLIENTS, 32);
        assert_eq!(rustic_sdk::abi::runtime::MAX_WAIT_HANDLES, 32);
    }
}
