// SPDX-License-Identifier: Apache-2.0
//! `RBus` binary wire dispatcher and isolated Ring-3 IPC broker event loop.

use core::ops::Range;

use rustic_rbus::{
    CallRequest, CallResponse, GrantId, GrantIssuePayload, RBusError, RBusReply, RBusRequest,
    RBusRequestPayload, ServiceDesc, SubjectId,
};

use crate::dynamic_services::{CallDispatch, DeferredReplyTarget};
use crate::engine::{BrokerEngine, BrokerFs, CallerContext, MAX_AUDIT_TAIL_LIMIT};

/// Maximum simultaneous IPC clients served by `rbus-broker`.
pub const MAX_CLIENTS: usize = 64;
/// Maximum broker-side wait budget (in 100 Hz ticks) accepted by `ui.poll_event`.
pub const MAX_UI_POLL_WAIT_TICKS: u64 = 20;

/// Selects a bounded slice of `handles` fitting inside kernel `MAX_WAIT_HANDLES`,
/// advancing `cursor` round-robin whenever `total > max_handles`.
pub fn wait_slice_range(total: usize, max_handles: usize, cursor: &mut usize) -> Range<usize> {
    if total == 0 || max_handles == 0 {
        return 0..0;
    }
    if total <= max_handles {
        *cursor = 0;
        return 0..total;
    }
    let start = *cursor % total;
    let end = (start + max_handles).min(total);
    *cursor = if end >= total { 0 } else { end };
    start..end
}

/// Outcome of dispatching a single client `RBusRequest` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchReply {
    /// Reply frame ready for immediate delivery to the calling client.
    Ready(RBusReply),
    /// Authorized dynamic-service call queued; reply will be delivered asynchronously
    /// when the provider completes, unregisters, disconnects, or times out.
    Deferred {
        forward_id: u64,
        correlation_id: u64,
    },
}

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
    match dispatch_request_step(engine, caller, request, now_tick, vmo_buf, None) {
        DispatchReply::Ready(reply) => reply,
        DispatchReply::Deferred {
            forward_id,
            correlation_id,
        } => RBusReply::ok(req_id, 0, forward_id, correlation_id, 0),
    }
}

/// Dispatches a single per-client `RBusRequest` while preserving asynchronous
/// [`DispatchReply::Deferred`] routing for dynamic Ring-3 service calls.
pub fn dispatch_request_step<F: BrokerFs>(
    engine: &mut BrokerEngine<F>,
    caller: CallerContext,
    request: RBusRequest,
    now_tick: u64,
    vmo_buf: Option<&mut [u8]>,
    deferred_target: Option<DeferredReplyTarget>,
) -> DispatchReply {
    let req_id = request.request_id;
    let reply = match request.payload {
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
                Ok(_) => {
                    return DispatchReply::Ready(RBusReply::err(req_id, RBusError::Invalid, 0));
                }
                Err(err) => return DispatchReply::Ready(RBusReply::err(req_id, err, 0)),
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
                Err(err) => return DispatchReply::Ready(RBusReply::err(req_id, err, 0)),
            };
            if let Some(buf) = vmo_buf.as_deref()
                && let Err(err) = vmo_range(buf.len(), out_offset, out_capacity)
            {
                return DispatchReply::Ready(RBusReply::err(req_id, err, 0));
            }
            match engine.handle_call_or_forward(caller, &call_req, now_tick, deferred_target) {
                CallDispatch::Immediate(call_resp) => encode_call_response_to_vmo(
                    req_id,
                    &call_resp,
                    vmo_buf,
                    out_offset,
                    out_capacity,
                ),
                CallDispatch::Deferred {
                    forward_id,
                    correlation_id,
                } => {
                    return DispatchReply::Deferred {
                        forward_id,
                        correlation_id,
                    };
                }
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
                Err(err) => return DispatchReply::Ready(RBusReply::err(req_id, err, 0)),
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
        RBusRequestPayload::RegisterService {
            desc_offset,
            desc_len,
        } => {
            let desc = match read_vmo_bytes(vmo_buf.as_deref(), desc_offset, desc_len)
                .and_then(ServiceDesc::decode)
            {
                Ok(d) => d,
                Err(err) => return DispatchReply::Ready(RBusReply::err(req_id, err, 0)),
            };
            match engine.handle_register_service(caller, desc, now_tick) {
                Ok(audit_seq) => RBusReply::ok(req_id, 0, 0, 0, audit_seq),
                Err((err, audit_seq)) => RBusReply::err(req_id, err, audit_seq),
            }
        }
        RBusRequestPayload::UnregisterService {
            name_offset,
            name_len,
        } => {
            let service = match read_vmo_bytes(vmo_buf.as_deref(), name_offset, name_len)
                .and_then(|raw| core::str::from_utf8(raw).map_err(|_| RBusError::ParseError))
            {
                Ok(name) => alloc::string::String::from(name),
                Err(err) => return DispatchReply::Ready(RBusReply::err(req_id, err, 0)),
            };
            match engine.handle_unregister_service(caller, &service, now_tick) {
                Ok((cancelled, audit_seq)) => RBusReply::ok(req_id, 0, cancelled, 0, audit_seq),
                Err((err, audit_seq)) => RBusReply::err(req_id, err, audit_seq),
            }
        }
        RBusRequestPayload::PollForward {
            out_offset,
            out_capacity,
        } => {
            let Some(buf) = vmo_buf else {
                return DispatchReply::Ready(RBusReply::err(req_id, RBusError::Invalid, 0));
            };
            let cap_range = match vmo_range(buf.len(), out_offset, out_capacity) {
                Ok(r) => r,
                Err(err) => return DispatchReply::Ready(RBusReply::err(req_id, err, 0)),
            };
            match engine.handle_poll_forward(caller, now_tick, cap_range.len() as u64) {
                Ok(None) => RBusReply::ok(req_id, 0, 0, 0, 0),
                Ok(Some((forward_id, encoded))) => {
                    match write_vmo_out(Some(buf), out_offset, out_capacity, &encoded) {
                        Ok(written) => RBusReply::ok(req_id, written, forward_id, 1, 0),
                        Err(err) => RBusReply::err(req_id, err, 0),
                    }
                }
                Err(err) => RBusReply::err(req_id, err, 0),
            }
        }
        RBusRequestPayload::CompleteForward {
            forward_id,
            resp_offset,
            resp_len,
        } => {
            let call_resp = match read_vmo_bytes(vmo_buf.as_deref(), resp_offset, resp_len)
                .and_then(CallResponse::decode)
            {
                Ok(r) => r,
                Err(err) => return DispatchReply::Ready(RBusReply::err(req_id, err, 0)),
            };
            match engine.handle_complete_forward(caller, forward_id, call_resp, resp_len, now_tick)
            {
                Ok(audit_seq) => RBusReply::ok(req_id, 0, forward_id, 0, audit_seq),
                Err(err) => RBusReply::err(req_id, err, 0),
            }
        }
    };
    DispatchReply::Ready(reply)
}

fn encode_call_response_to_vmo(
    req_id: u64,
    call_resp: &CallResponse,
    vmo_buf: Option<&mut [u8]>,
    out_offset: u64,
    out_capacity: u64,
) -> RBusReply {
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

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use crate::audio_client::AudioDriverClient;
    use crate::driver_vm_client::DriverVmClient;
    use crate::engine::BOOT_GEN;
    #[cfg(feature = "llm-bridge")]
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

    use super::{MAX_CLIENTS, MAX_UI_POLL_WAIT_TICKS, wait_slice_range};
    const POLL_TIMEOUT_TICKS: u64 = 50;
    const SEND_TIMEOUT_TICKS: u64 = 20;
    const PRIMARY_SEND_TIMEOUT_TICKS: u64 = 200;

    struct PendingUiWait {
        target: DeferredReplyTarget,
        caller: CallerContext,
        req: CallRequest,
        deadline_tick: u64,
    }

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
        pending_reply: Option<(u64, RBusReply, u64)>,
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
                pending_reply: None,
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

        fn flush_pending_reply(&mut self, now_tick: u64) -> Result<bool, rustic_sdk::Error> {
            let Some((correlation, reply, deadline)) = self.pending_reply else {
                return Ok(true);
            };
            let wire = reply.encode();
            let message = Message::new(correlation, &wire)?;
            match self.endpoint.send(&message) {
                Ok(()) => {
                    self.pending_reply = None;
                    Ok(true)
                }
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                    if now_tick >= deadline {
                        Err(rustic_sdk::Error::Protocol)
                    } else {
                        Ok(false)
                    }
                }
                Err(err) => Err(err),
            }
        }

        fn send_reply(
            &mut self,
            correlation: u64,
            reply: RBusReply,
            now_tick: u64,
        ) -> Result<(), rustic_sdk::Error> {
            let wire = reply.encode();
            let message = Message::new(correlation, &wire)?;
            match self.endpoint.send(&message) {
                Ok(()) => Ok(()),
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                    if self.pending_reply.is_some() {
                        return Err(rustic_sdk::Error::Protocol);
                    }
                    let budget = if self.is_primary {
                        PRIMARY_SEND_TIMEOUT_TICKS
                    } else {
                        SEND_TIMEOUT_TICKS
                    };
                    self.pending_reply =
                        Some((correlation, reply, now_tick.saturating_add(budget)));
                    Ok(())
                }
                Err(err) => Err(err),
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
        let mut pending_ui_waits: Vec<PendingUiWait> = Vec::new();
        let mut wait_cursor = 0usize;

        loop {
            let mut idx = 0usize;
            let mut primary_closed = false;
            let mut made_progress = false;

            while idx < clients.len() {
                let tick_now = sdk_runtime::clock();
                match clients[idx].flush_pending_reply(tick_now) {
                    Ok(true) => {}
                    Ok(false) => {
                        idx += 1;
                        continue;
                    }
                    Err(_) => {
                        made_progress = true;
                        if clients[idx].is_primary {
                            primary_closed = true;
                            break;
                        }
                        drop_client(&mut engine, &mut clients, &mut pending_ui_waits, idx);
                        continue;
                    }
                }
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
                        drop_client(&mut engine, &mut clients, &mut pending_ui_waits, idx);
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
                let outcome = if !sender_ok {
                    DispatchReply::Ready(RBusReply::err(0, RBusError::Denied, 0))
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
                            } => DispatchReply::Ready(clients[idx].attach_vmo(
                                request.request_id,
                                vmo_handle,
                                vmo_bytes,
                            )),
                            RBusRequestPayload::RegisterClient {
                                endpoint_token,
                                boot_gen,
                                pid,
                                is_admin,
                            } => {
                                let reply = if !caller.is_admin {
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
                                };
                                DispatchReply::Ready(reply)
                            }
                            RBusRequestPayload::Call {
                                req_offset,
                                req_len,
                                out_offset,
                                out_capacity,
                                tick: _,
                            } => {
                                let target = DeferredReplyTarget {
                                    client_endpoint_token: clients[idx].endpoint.token(),
                                    ipc_correlation: correlation,
                                    request_id: request.request_id,
                                    out_offset,
                                    out_capacity,
                                };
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
                                    target,
                                    &mut pending_ui_waits,
                                )
                            }
                            _ => {
                                let vmo_slice =
                                    clients[idx].vmo.as_mut().and_then(AttachedVmo::slice_mut);
                                dispatch_request_step(
                                    &mut engine,
                                    caller,
                                    request,
                                    now_tick,
                                    vmo_slice,
                                    None,
                                )
                            }
                        },
                        Err(err) => DispatchReply::Ready(RBusReply::err(0, err, 0)),
                    }
                };

                if let DispatchReply::Ready(reply) = outcome
                    && clients[idx]
                        .send_reply(correlation, reply, now_tick)
                        .is_err()
                {
                    if clients[idx].is_primary {
                        primary_closed = true;
                        break;
                    }
                    drop_client(&mut engine, &mut clients, &mut pending_ui_waits, idx);
                    continue;
                }
                idx += 1;
            }

            let loop_tick = sdk_runtime::clock();
            if engine.sweep_expired_forwards(loop_tick) > 0
                || deliver_completed_forwards(
                    &mut engine,
                    &mut clients,
                    &mut pending_ui_waits,
                    loop_tick,
                    &mut primary_closed,
                )
                || pump_pending_ui_waits(
                    &mut engine,
                    &mut clients,
                    &mut pending_ui_waits,
                    loop_tick,
                    &mut primary_closed,
                )
            {
                made_progress = true;
            }

            if engine.has_active_ota_job() && engine.step_ota_async(sdk_runtime::clock()) {
                made_progress = true;
            }

            if primary_closed {
                break;
            }

            if !made_progress {
                tokens.clear();
                let mut has_pending_reply = false;
                for slot in &clients {
                    if slot.pending_reply.is_some() {
                        has_pending_reply = true;
                    }
                    tokens.push(slot.endpoint.token());
                }
                let range =
                    wait_slice_range(tokens.len(), rt_abi::MAX_WAIT_HANDLES, &mut wait_cursor);
                let wait_ticks = if has_pending_reply
                    || !pending_ui_waits.is_empty()
                    || engine.has_active_ota_job()
                    || tokens.len() > rt_abi::MAX_WAIT_HANDLES
                {
                    1
                } else {
                    POLL_TIMEOUT_TICKS
                };
                match sdk_runtime::wait_set(&tokens[range], wait_ticks) {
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
        pending_ui_waits: &mut Vec<PendingUiWait>,
        idx: usize,
    ) {
        let removed = clients.swap_remove(idx);
        let endpoint_token = removed.endpoint.token();
        let subject = SubjectId::new(removed.boot_gen, removed.expected_pid);
        removed.close();
        pending_ui_waits.retain(|w| w.target.client_endpoint_token != endpoint_token);
        engine
            .dynamic_services_mut()
            .clear_caller_endpoint(endpoint_token);
        let remaining = clients
            .iter()
            .map(|slot| SubjectId::new(slot.boot_gen, slot.expected_pid));
        engine.connection_closed(subject, remaining);
    }

    /// Re-polls server-side `ui.poll_event` waiters and wakes them on event arrival or deadline.
    fn pump_pending_ui_waits<F: BrokerFs>(
        engine: &mut BrokerEngine<F>,
        clients: &mut Vec<ClientSlot>,
        pending_ui_waits: &mut Vec<PendingUiWait>,
        now_tick: u64,
        primary_closed: &mut bool,
    ) -> bool {
        if pending_ui_waits.is_empty() {
            return false;
        }
        let mut woke_any = false;
        let mut i = 0usize;
        while i < pending_ui_waits.len() {
            let expired = now_tick >= pending_ui_waits[i].deadline_tick;
            let resp = engine.handle_call(
                pending_ui_waits[i].caller,
                &pending_ui_waits[i].req,
                now_tick,
            );
            let has_event = resp.status.is_err()
                || resp.payload.get("has_event").and_then(Value::as_bool) == Some(true);
            if !has_event && !expired {
                i += 1;
                continue;
            }
            let wait = pending_ui_waits.swap_remove(i);
            let Some(pos) = clients
                .iter()
                .position(|slot| slot.endpoint.token() == wait.target.client_endpoint_token)
            else {
                continue;
            };
            let vmo_slice = clients[pos].vmo.as_mut().and_then(AttachedVmo::slice_mut);
            let reply = encode_call_response_to_vmo(
                wait.target.request_id,
                &resp,
                vmo_slice,
                wait.target.out_offset,
                wait.target.out_capacity,
            );
            woke_any = true;
            if clients[pos]
                .send_reply(wait.target.ipc_correlation, reply, now_tick)
                .is_err()
            {
                if clients[pos].is_primary {
                    *primary_closed = true;
                    break;
                }
                drop_client(engine, clients, pending_ui_waits, pos);
            }
        }
        woke_any
    }

    /// Delivers all completed/cancelled/timed-out dynamic service responses to waiting callers.
    fn deliver_completed_forwards<F: BrokerFs>(
        engine: &mut BrokerEngine<F>,
        clients: &mut Vec<ClientSlot>,
        pending_ui_waits: &mut Vec<PendingUiWait>,
        now_tick: u64,
        primary_closed: &mut bool,
    ) -> bool {
        let completed = engine.take_completed_forwards();
        if completed.is_empty() {
            return false;
        }
        for item in completed {
            let Some(target) = item.target else {
                continue;
            };
            let Some(pos) = clients
                .iter()
                .position(|slot| slot.endpoint.token() == target.client_endpoint_token)
            else {
                continue;
            };
            let vmo_slice = clients[pos].vmo.as_mut().and_then(AttachedVmo::slice_mut);
            let reply = encode_call_response_to_vmo(
                target.request_id,
                &item.response,
                vmo_slice,
                target.out_offset,
                target.out_capacity,
            );
            if clients[pos]
                .send_reply(target.ipc_correlation, reply, now_tick)
                .is_err()
            {
                if clients[pos].is_primary {
                    *primary_closed = true;
                    break;
                }
                drop_client(engine, clients, pending_ui_waits, pos);
            }
        }
        true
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
        target: DeferredReplyTarget,
        pending_ui_waits: &mut Vec<PendingUiWait>,
    ) -> DispatchReply {
        let call_req = match read_vmo_bytes(vmo_buf.as_deref(), req_offset, req_len)
            .and_then(CallRequest::decode)
        {
            Ok(req) => req,
            Err(err) => return DispatchReply::Ready(RBusReply::err(req_id, err, 0)),
        };
        if let Some(buf) = vmo_buf.as_deref()
            && let Err(err) = vmo_range(buf.len(), out_offset, out_capacity)
        {
            return DispatchReply::Ready(RBusReply::err(req_id, err, 0));
        }

        let dispatch = if call_req.service == "broker" && call_req.action == "attach_net" {
            CallDispatch::Immediate(handle_attach_backend(
                engine,
                caller,
                &call_req,
                tick,
                |ep, pid| NetSrvClient::connect(ep, pid).map_err(|e| (e.rbus_error, e.detail)),
                |eng, client| eng.attach_net(Box::new(client)),
                BrokerEngine::record_net_attach,
            ))
        } else if call_req.service == "broker" && call_req.action == "attach_ui" {
            CallDispatch::Immediate(handle_attach_backend(
                engine,
                caller,
                &call_req,
                tick,
                |ep, pid| CompositorClient::connect(ep, pid).map_err(|e| (e.rbus_error, e.detail)),
                |eng, client| eng.attach_ui(Box::new(client)),
                BrokerEngine::record_ui_attach,
            ))
        } else if call_req.service == "broker" && call_req.action == "attach_audio" {
            CallDispatch::Immediate(handle_attach_backend(
                engine,
                caller,
                &call_req,
                tick,
                |ep, pid| AudioDriverClient::connect(ep, pid).map_err(|e| (e.rbus_error, e.detail)),
                |eng, client| eng.attach_audio(Box::new(client)),
                BrokerEngine::record_audio_attach,
            ))
        } else if call_req.service == "broker" && call_req.action == "attach_driver_vm" {
            CallDispatch::Immediate(handle_attach_backend(
                engine,
                caller,
                &call_req,
                tick,
                |ep, pid| DriverVmClient::connect(ep, pid).map_err(|e| (e.rbus_error, e.detail)),
                |eng, client| eng.attach_driver_vm(Box::new(client)),
                BrokerEngine::record_driver_vm_attach,
            ))
        } else {
            #[cfg(feature = "llm-bridge")]
            if call_req.service == "broker" && call_req.action == "attach_llm" {
                CallDispatch::Immediate(handle_attach_backend(
                    engine,
                    caller,
                    &call_req,
                    tick,
                    |ep, pid| {
                        VsockLlmClient::connect(ep, pid).map_err(|e| (e.rbus_error, e.detail))
                    },
                    |eng, client| eng.attach_llm(Box::new(client)),
                    BrokerEngine::record_llm_attach,
                ))
            } else {
                engine.handle_call_or_forward(caller, &call_req, tick, Some(target))
            }
            #[cfg(not(feature = "llm-bridge"))]
            {
                engine.handle_call_or_forward(caller, &call_req, tick, Some(target))
            }
        };

        match dispatch {
            CallDispatch::Immediate(call_resp) => {
                if call_req.service == "ui"
                    && call_req.action == "poll_event"
                    && call_resp.status.is_ok()
                    && call_resp.payload.get("has_event").and_then(Value::as_bool) == Some(false)
                    && let Some(wait_ticks) = call_req
                        .arg("wait_ticks")
                        .and_then(Value::as_u64)
                        .filter(|&w| w > 0 && w <= MAX_UI_POLL_WAIT_TICKS)
                {
                    pending_ui_waits
                        .retain(|w| w.target.client_endpoint_token != target.client_endpoint_token);
                    if pending_ui_waits.len() < MAX_CLIENTS {
                        pending_ui_waits.push(PendingUiWait {
                            target,
                            caller,
                            req: call_req,
                            deadline_tick: tick.saturating_add(wait_ticks),
                        });
                        return DispatchReply::Deferred {
                            forward_id: 0,
                            correlation_id: 0,
                        };
                    }
                }
                DispatchReply::Ready(encode_call_response_to_vmo(
                    req_id,
                    &call_resp,
                    vmo_buf,
                    out_offset,
                    out_capacity,
                ))
            }
            CallDispatch::Deferred {
                forward_id,
                correlation_id,
            } => DispatchReply::Deferred {
                forward_id,
                correlation_id,
            },
        }
    }

    fn handle_attach_backend<F: BrokerFs, B>(
        engine: &mut BrokerEngine<F>,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
        connect: impl FnOnce(u64, u64) -> Result<B, (RBusError, &'static str)>,
        attach: impl FnOnce(&mut BrokerEngine<F>, B),
        record: impl Fn(&mut BrokerEngine<F>, CallerContext, AuditOutcome, &str, u64) -> u64,
    ) -> CallResponse {
        let err_resp = |status: RBusError, detail: &str, audit_seq: u64| CallResponse {
            status: Err(status),
            new_version: None,
            payload: Value::Map(vec![(
                String::from("error"),
                Value::Str(String::from(detail)),
            )]),
            audit_seq,
        };
        if !caller.is_admin {
            let audit_seq = record(engine, caller, AuditOutcome::Denied, "admin_required", tick);
            return err_resp(RBusError::Denied, "admin_required", audit_seq);
        }
        let Some(endpoint_token) = req.arg("endpoint").and_then(Value::as_u64) else {
            let audit_seq = record(
                engine,
                caller,
                AuditOutcome::Error,
                "missing_endpoint",
                tick,
            );
            return err_resp(RBusError::Invalid, "missing_endpoint", audit_seq);
        };
        let expected_pid = req.arg("pid").and_then(Value::as_u64).unwrap_or(0);
        match connect(endpoint_token, expected_pid) {
            Ok(client) => {
                attach(engine, client);
                let audit_seq = record(engine, caller, AuditOutcome::Allowed, "attached", tick);
                CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("attached"), Value::Bool(true))]),
                    audit_seq,
                }
            }
            Err((rbus_error, detail)) => {
                let audit_seq = record(
                    engine,
                    caller,
                    AuditOutcome::from_error(rbus_error),
                    detail,
                    tick,
                );
                err_resp(rbus_error, detail, audit_seq)
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::run;

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;
