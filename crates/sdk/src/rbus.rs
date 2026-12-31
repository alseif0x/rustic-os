// SPDX-License-Identifier: Apache-2.0
//! Ergonomic Ring-3 `RBus` client and portable `RBus` types.
//!
//! Pure `rustic-rbus` types are re-exported on every target for host-side testing.
//! The IPC + shared-VMO [`RBusClient`] exists on the guest target (`x86_64-unknown-none`).

pub use rustic_rbus::{
    ActionDesc, ActionMask, AuditEntry, AuditMeta, AuditOutcome, AutonomyMode, CallRequest,
    CallResponse, ConfirmationPolicy, ForwardedCall, GrantId, GrantIssuePayload, GrantRecord,
    GrantSummary, ParamDesc, ParamType, RBusError, ResourceScope, ServiceDesc, SubjectId, Value,
    normalize_workspace_path,
};

/// Default kernel boot generation used for [`SubjectId`] registration and grants.
pub const DEFAULT_BOOT_GEN: u64 = 1;

/// Number of 4 KiB pages allocated for each [`RBusClient`]'s shared transfer VMO (384 KiB:
/// 128 KiB request buffer + 256 KiB response buffer supporting full-resolution 1280x800 PNG
/// screenshots, `.tar.gz` archives, and multi-turn LLM tool contexts over `RBus`).
pub const TRANSFER_VMO_PAGES: u64 = 96;
/// Byte size of the shared transfer VMO (`96 * 4096 = 393_216`).
pub const TRANSFER_VMO_BYTES: usize =
    (TRANSFER_VMO_PAGES as usize) * (crate::vmo::PAGE_SIZE as usize);

/// Maximum encoded `CallRequest` payload size placed in the shared transfer VMO (128 KiB).
pub const CALL_IN_CAP: usize = 131_072;
/// Maximum encoded `CallResponse` payload size returned in the shared transfer VMO (256 KiB).
pub const CALL_OUT_CAP: usize = TRANSFER_VMO_BYTES - CALL_IN_CAP;

#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
const IN_OFF: usize = 0;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
const CALL_OUT_OFF: usize = CALL_IN_CAP;

#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
const NAME_IN_OFF: usize = 0;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
const NAME_IN_CAP: usize = 256;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
const DESC_OUT_OFF: usize = NAME_IN_CAP;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
const DESC_OUT_CAP: usize = TRANSFER_VMO_BYTES - DESC_OUT_OFF;

#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
const FULL_OUT_OFF: usize = 0;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
const FULL_OUT_CAP: usize = TRANSFER_VMO_BYTES;

#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
fn write_vmo_bytes(
    buf: &mut [u8],
    offset: usize,
    max_len: usize,
    data: &[u8],
) -> Result<(u64, u64), RBusError> {
    if data.len() > max_len {
        return Err(RBusError::TooLarge);
    }
    let end = offset.checked_add(data.len()).ok_or(RBusError::TooLarge)?;
    let dst = buf.get_mut(offset..end).ok_or(RBusError::TooLarge)?;
    dst.copy_from_slice(data);
    Ok((offset as u64, data.len() as u64))
}

#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
fn write_service_name(buf: &mut [u8], service: &str) -> Result<(u64, u64), RBusError> {
    if service.is_empty() {
        return Err(RBusError::Invalid);
    }
    write_vmo_bytes(buf, NAME_IN_OFF, NAME_IN_CAP, service.as_bytes())
}

#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
fn read_vmo_slice(buf: &[u8], offset: usize, max_cap: usize, len: u64) -> Result<&[u8], RBusError> {
    let count = usize::try_from(len).map_err(|_| RBusError::Io)?;
    if count > max_cap {
        return Err(RBusError::Io);
    }
    let end = offset.checked_add(count).ok_or(RBusError::Io)?;
    buf.get(offset..end).ok_or(RBusError::Io)
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use alloc::{string::String, vec::Vec};
    use rustic_abi::ipc as ipc_abi;
    use rustic_rbus::{
        RBusReply, RBusRequest, RBusRequestPayload, decode_entries, decode_grant_records,
        decode_service_list,
    };

    use crate::{
        ipc::{Endpoint, Message},
        runtime,
        vmo::{RIGHT_MAP, RIGHT_READ, RIGHT_WRITE, Vmo, VmoMapping},
    };

    /// Maximum ticks to wait for one synchronous `RBus` RPC round-trip.
    const RPC_TIMEOUT_TICKS: u64 = 12_000;

    /// Synchronous Ring-3 client for `rbus-broker`.
    ///
    /// Owns the IPC [`Endpoint`] and a reusable 384 KiB mapped shared [`Vmo`]
    /// attached on [`RBusClient::connect`]. Dropping an [`RBusClient`] unmaps and
    /// closes the transfer VMO and closes the IPC endpoint cleanly.
    pub struct RBusClient {
        endpoint: Option<Endpoint>,
        vmo: Option<Vmo>,
        mapping: Option<VmoMapping>,
        next_request_id: u64,
    }

    impl RBusClient {
        /// Connects to `rbus-broker` over `channel_token`, allocating, mapping,
        /// sharing, and attaching a 96-page (384 KiB) transfer VMO.
        pub fn connect(channel_token: u64) -> Result<Self, RBusError> {
            if channel_token == 0 {
                return Err(RBusError::Invalid);
            }
            let endpoint = Endpoint::from_bootstrap(channel_token);
            let Ok(vmo) = Vmo::create(TRANSFER_VMO_PAGES) else {
                let _ = endpoint.close();
                return Err(RBusError::Full);
            };
            let Ok(mapping) = vmo.map(true) else {
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(RBusError::Io);
            };
            if mapping.len() < TRANSFER_VMO_BYTES {
                let _ = mapping.unmap();
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(RBusError::Io);
            }
            let Ok(peer_handle) = vmo.share(&endpoint, RIGHT_READ | RIGHT_WRITE | RIGHT_MAP) else {
                let _ = mapping.unmap();
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(RBusError::Io);
            };

            let mut client = Self {
                endpoint: Some(endpoint),
                vmo: Some(vmo),
                mapping: Some(mapping),
                next_request_id: 1,
            };
            client.rpc(RBusRequestPayload::AttachVmo {
                vmo_handle: peer_handle,
                vmo_bytes: TRANSFER_VMO_BYTES as u64,
            })?;
            Ok(client)
        }

        /// Returns `true` when the broker has closed this client's IPC channel.
        pub fn is_closed(&self) -> bool {
            let Some(ep) = self.endpoint.as_ref() else {
                return true;
            };
            matches!(
                runtime::wait_set(&[ep.token()], 0),
                Err(runtime::Error::Closed | runtime::Error::Invalid)
            )
        }

        /// Returns the underlying local IPC endpoint token (`0` if already closed).
        pub fn endpoint_token(&self) -> u64 {
            self.endpoint.as_ref().map_or(0, Endpoint::token)
        }

        /// Lists all services registered with `rbus-broker` (discovery grants zero authority).
        pub fn list(&mut self) -> Result<Vec<String>, RBusError> {
            let reply = self.rpc(RBusRequestPayload::List {
                out_offset: FULL_OUT_OFF as u64,
                out_capacity: FULL_OUT_CAP as u64,
            })?;
            let raw = read_vmo_slice(
                self.vmo_slice()?,
                FULL_OUT_OFF,
                FULL_OUT_CAP,
                reply.bytes_written,
            )?;
            decode_service_list(raw)
        }

        /// Queries the full typed [`ServiceDesc`] for `service`.
        pub fn describe(&mut self, service: &str) -> Result<ServiceDesc, RBusError> {
            let (name_offset, name_len) = write_service_name(self.vmo_slice_mut()?, service)?;
            let reply = self.rpc(RBusRequestPayload::Describe {
                name_offset,
                name_len,
                out_offset: DESC_OUT_OFF as u64,
                out_capacity: DESC_OUT_CAP as u64,
            })?;
            let raw = read_vmo_slice(
                self.vmo_slice()?,
                DESC_OUT_OFF,
                DESC_OUT_CAP,
                reply.bytes_written,
            )?;
            ServiceDesc::decode(raw)
        }

        /// Invokes a typed `RBus` service action.
        ///
        /// Returns `Ok(CallResponse)` for every call evaluated by the broker (including
        /// `Denied`, `Revoked`, `Conflict`, `Expired`, and `ConfirmationRequired` inside
        /// `CallResponse::status` along with `audit_seq` and `new_version`), reserving
        /// `Err(RBusError)` for transport, VMO, or wire-codec failures.
        pub fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let encoded = req.encode()?;
            let (req_offset, req_len) =
                write_vmo_bytes(self.vmo_slice_mut()?, IN_OFF, CALL_IN_CAP, &encoded)?;
            let tick = runtime::clock();
            let reply = self.rpc(RBusRequestPayload::Call {
                req_offset,
                req_len,
                out_offset: CALL_OUT_OFF as u64,
                out_capacity: CALL_OUT_CAP as u64,
                tick,
            })?;
            let raw = read_vmo_slice(
                self.vmo_slice()?,
                CALL_OUT_OFF,
                CALL_OUT_CAP,
                reply.bytes_written,
            )?;
            CallResponse::decode(raw)
        }

        /// Issues a new scoped `ADR-0002` capability grant (admin clients only).
        pub fn grant_issue(&mut self, payload: &GrantIssuePayload) -> Result<GrantId, RBusError> {
            let encoded = payload.encode()?;
            let (req_offset, req_len) =
                write_vmo_bytes(self.vmo_slice_mut()?, IN_OFF, TRANSFER_VMO_BYTES, &encoded)?;
            let tick = runtime::clock();
            let reply = self.rpc(RBusRequestPayload::GrantIssue {
                req_offset,
                req_len,
                tick,
            })?;
            if reply.value0 == 0 {
                return Err(RBusError::Io);
            }
            Ok(GrantId(reply.value0))
        }

        /// Revokes a single grant by [`GrantId`] in O(1) time (admin clients only).
        pub fn grant_revoke(&mut self, id: GrantId) -> Result<(), RBusError> {
            let tick = runtime::clock();
            self.rpc(RBusRequestPayload::GrantRevoke {
                grant_id: id.raw(),
                tick,
            })?;
            Ok(())
        }

        /// Revokes all live grants for `subject` in O(1) time, returning the number
        /// of newly revoked grant records (admin clients only).
        pub fn revoke_subject(&mut self, subject: SubjectId) -> Result<u64, RBusError> {
            let tick = runtime::clock();
            let reply = self.rpc(RBusRequestPayload::RevokeSubject {
                boot_gen: subject.boot_gen,
                pid: subject.pid,
                tick,
            })?;
            Ok(reply.value0)
        }

        /// Lists all recorded grants held by `rbus-broker` (admin clients only).
        pub fn grant_list(&mut self) -> Result<Vec<GrantRecord>, RBusError> {
            let reply = self.rpc(RBusRequestPayload::GrantList {
                out_offset: FULL_OUT_OFF as u64,
                out_capacity: FULL_OUT_CAP as u64,
            })?;
            let raw = read_vmo_slice(
                self.vmo_slice()?,
                FULL_OUT_OFF,
                FULL_OUT_CAP,
                reply.bytes_written,
            )?;
            decode_grant_records(raw)
        }

        /// Fetches up to `max_entries` recent structured audit entries (admin clients only).
        pub fn audit_tail(&mut self, max_entries: usize) -> Result<Vec<AuditEntry>, RBusError> {
            let limit = u64::try_from(max_entries).map_err(|_| RBusError::TooLarge)?;
            let reply = self.rpc(RBusRequestPayload::AuditTail {
                max_entries: limit,
                out_offset: FULL_OUT_OFF as u64,
                out_capacity: FULL_OUT_CAP as u64,
            })?;
            let raw = read_vmo_slice(
                self.vmo_slice()?,
                FULL_OUT_OFF,
                FULL_OUT_CAP,
                reply.bytes_written,
            )?;
            decode_entries(raw)
        }

        /// Registers an additional IPC client slot with `rbus-broker` (admin clients only).
        pub fn register_client(
            &mut self,
            endpoint_token: u64,
            client_pid: u64,
            is_admin: bool,
        ) -> Result<(), RBusError> {
            if endpoint_token == 0 || client_pid == 0 {
                return Err(RBusError::Invalid);
            }
            self.rpc(RBusRequestPayload::RegisterClient {
                endpoint_token,
                boot_gen: DEFAULT_BOOT_GEN,
                pid: client_pid,
                is_admin,
            })?;
            Ok(())
        }

        /// Dynamically registers a Ring-3 `RBus` service descriptor owned by this client.
        ///
        /// Requires administrator privilege or an active `ActionMask::ADMIN` grant on
        /// `ResourceScope::Service(desc.name)`.
        pub fn register_service(&mut self, desc: &ServiceDesc) -> Result<(), RBusError> {
            let encoded = desc.encode()?;
            let (desc_offset, desc_len) =
                write_vmo_bytes(self.vmo_slice_mut()?, IN_OFF, CALL_IN_CAP, &encoded)?;
            self.rpc(RBusRequestPayload::RegisterService {
                desc_offset,
                desc_len,
            })?;
            Ok(())
        }

        /// Unregisters a previously registered dynamic Ring-3 service (owner or admin only).
        pub fn unregister_service(&mut self, name: &str) -> Result<(), RBusError> {
            let (name_offset, name_len) = write_service_name(self.vmo_slice_mut()?, name)?;
            self.rpc(RBusRequestPayload::UnregisterService {
                name_offset,
                name_len,
            })?;
            Ok(())
        }

        /// Non-blocking poll for the next broker-authorized [`ForwardedCall`] targeting
        /// any dynamic service owned by this client (`Ok(None)` when the queue is empty).
        pub fn poll_forward(&mut self) -> Result<Option<ForwardedCall>, RBusError> {
            let reply = self.rpc(RBusRequestPayload::PollForward {
                out_offset: FULL_OUT_OFF as u64,
                out_capacity: FULL_OUT_CAP as u64,
            })?;
            if reply.value1 == 0 {
                return Ok(None);
            }
            let raw = read_vmo_slice(
                self.vmo_slice()?,
                FULL_OUT_OFF,
                FULL_OUT_CAP,
                reply.bytes_written,
            )?;
            let call = ForwardedCall::decode(raw)?;
            if call.forward_id != reply.value0 {
                return Err(RBusError::Io);
            }
            Ok(Some(call))
        }

        /// Delivers an encoded [`CallResponse`] for a previously polled `forward_id`.
        pub fn complete_forward(
            &mut self,
            forward_id: u64,
            resp: &CallResponse,
        ) -> Result<(), RBusError> {
            if forward_id == 0 {
                return Err(RBusError::Invalid);
            }
            let encoded = resp.encode()?;
            let (resp_offset, resp_len) =
                write_vmo_bytes(self.vmo_slice_mut()?, IN_OFF, TRANSFER_VMO_BYTES, &encoded)?;
            self.rpc(RBusRequestPayload::CompleteForward {
                forward_id,
                resp_offset,
                resp_len,
            })?;
            Ok(())
        }

        fn vmo_slice(&self) -> Result<&[u8], RBusError> {
            self.mapping
                .as_ref()
                .map(VmoMapping::as_slice)
                .ok_or(RBusError::Io)
        }

        fn vmo_slice_mut(&mut self) -> Result<&mut [u8], RBusError> {
            self.mapping
                .as_mut()
                .and_then(VmoMapping::as_mut_slice)
                .ok_or(RBusError::Io)
        }

        fn rpc(&mut self, payload: RBusRequestPayload) -> Result<RBusReply, RBusError> {
            let req_id = self.next_request_id;
            self.next_request_id = req_id.wrapping_add(1).max(1);
            let frame = RBusRequest {
                request_id: req_id,
                payload,
            }
            .encode();
            let msg = Message::new(req_id, &frame).map_err(|_| RBusError::Io)?;
            let endpoint = self.endpoint.as_ref().ok_or(RBusError::Io)?;
            let deadline = runtime::clock().saturating_add(RPC_TIMEOUT_TICKS);

            loop {
                match endpoint.send(&msg) {
                    Ok(()) => break,
                    Err(crate::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                        if runtime::clock() >= deadline {
                            return Err(RBusError::Io);
                        }
                        runtime::wait_set(&[endpoint.token()], 10).map_err(|_| RBusError::Io)?;
                    }
                    Err(_) => return Err(RBusError::Io),
                }
            }

            loop {
                match endpoint.receive() {
                    Ok(reply_msg) => {
                        if reply_msg.correlation() < req_id {
                            // Discard stale late reply from an earlier timed-out RPC so
                            // long-lived services (`sshd`, `settings`, `store`) never desync.
                            continue;
                        }
                        if reply_msg.correlation() != req_id {
                            return Err(RBusError::Io);
                        }
                        let reply = RBusReply::decode(reply_msg.payload())?;
                        if reply.request_id < req_id {
                            continue;
                        }
                        if reply.request_id != req_id {
                            reply.status?;
                            return Err(RBusError::Io);
                        }
                        reply.status?;
                        return Ok(reply);
                    }
                    Err(crate::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                        if runtime::clock() >= deadline {
                            return Err(RBusError::Io);
                        }
                        runtime::wait_set(&[endpoint.token()], 20).map_err(|_| RBusError::Io)?;
                    }
                    Err(_) => return Err(RBusError::Io),
                }
            }
        }
    }

    impl Drop for RBusClient {
        fn drop(&mut self) {
            if let Some(mapping) = self.mapping.take() {
                let _ = mapping.unmap();
            }
            if let Some(vmo) = self.vmo.take() {
                let _ = vmo.close();
            }
            if let Some(endpoint) = self.endpoint.take() {
                let _ = endpoint.close();
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::RBusClient;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{string::String, vec};

    #[test]
    fn transfer_layout_and_vmo_helpers_enforce_bounds() {
        const {
            assert!(TRANSFER_VMO_PAGES == 96);
            assert!(TRANSFER_VMO_BYTES == 393_216);
            assert!(CALL_IN_CAP == 131_072);
            assert!(CALL_OUT_CAP == 262_144);
            assert!(CALL_OUT_CAP >= 224_000);
            assert!(IN_OFF + CALL_IN_CAP == CALL_OUT_OFF);
            assert!(CALL_OUT_OFF + CALL_OUT_CAP == TRANSFER_VMO_BYTES);
            assert!(NAME_IN_OFF + NAME_IN_CAP == DESC_OUT_OFF);
            assert!(DESC_OUT_OFF + DESC_OUT_CAP == TRANSFER_VMO_BYTES);
            assert!(FULL_OUT_OFF + FULL_OUT_CAP == TRANSFER_VMO_BYTES);
            assert!(DEFAULT_BOOT_GEN == 1);
        }

        let mut buf = vec![0u8; TRANSFER_VMO_BYTES];
        let (off, len) = write_service_name(&mut buf, "vfs").unwrap();
        assert_eq!((off, len), (0, 3));
        assert_eq!(&buf[0..3], b"vfs");

        assert_eq!(write_service_name(&mut buf, ""), Err(RBusError::Invalid));
        let oversized_name = core::str::from_utf8(&[b'x'; NAME_IN_CAP + 1]).unwrap();
        assert_eq!(
            write_service_name(&mut buf, oversized_name),
            Err(RBusError::TooLarge)
        );

        let req = CallRequest {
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
        };
        let encoded_req = req.encode().unwrap();
        let (req_off, req_len) =
            write_vmo_bytes(&mut buf, IN_OFF, CALL_IN_CAP, &encoded_req).unwrap();
        assert_eq!(req_off, 0);
        let decoded_req =
            CallRequest::decode(read_vmo_slice(&buf, IN_OFF, CALL_IN_CAP, req_len).unwrap())
                .unwrap();
        assert_eq!(decoded_req, req);

        let resp = CallResponse {
            status: Err(RBusError::Conflict),
            new_version: Some(3),
            payload: Value::Map(vec![
                (String::from("current_version"), Value::U64(3)),
                (String::from("expected_version"), Value::U64(2)),
            ]),
            audit_seq: 9,
        };
        let encoded_resp = resp.encode().unwrap();
        let (_, resp_len) =
            write_vmo_bytes(&mut buf, CALL_OUT_OFF, CALL_OUT_CAP, &encoded_resp).unwrap();
        let decoded_resp = CallResponse::decode(
            read_vmo_slice(&buf, CALL_OUT_OFF, CALL_OUT_CAP, resp_len).unwrap(),
        )
        .unwrap();
        assert_eq!(decoded_resp, resp);

        assert_eq!(
            read_vmo_slice(&buf, CALL_OUT_OFF, CALL_OUT_CAP, (CALL_OUT_CAP + 1) as u64),
            Err(RBusError::Io)
        );
        assert_eq!(
            write_vmo_bytes(&mut buf, IN_OFF, CALL_IN_CAP, &vec![0u8; CALL_IN_CAP + 1]),
            Err(RBusError::TooLarge)
        );
    }

    #[test]
    fn large_128k_streaming_request_fits_without_shrinking_output_budget() {
        const _: () = {
            assert!(CALL_IN_CAP == 131_072);
            assert!(CALL_OUT_CAP >= 224_000);
            assert!(CALL_OUT_CAP == 262_144);
        };

        let large_body = "x".repeat(120_000);
        let req = CallRequest {
            service: String::from("net"),
            action: String::from("https_stream_start"),
            resource: String::from("service:net"),
            args: vec![
                (
                    String::from("host"),
                    Value::Str(String::from("api.openai.com")),
                ),
                (String::from("port"), Value::U64(443)),
                (
                    String::from("path"),
                    Value::Str(String::from("/v1/chat/completions")),
                ),
                (String::from("body"), Value::Str(large_body.clone())),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let encoded = req.encode().expect("120 KiB streaming CallRequest encodes");
        assert!(encoded.len() <= CALL_IN_CAP);

        let mut buf = vec![0u8; TRANSFER_VMO_BYTES];
        let (off, len) = write_vmo_bytes(&mut buf, IN_OFF, CALL_IN_CAP, &encoded).unwrap();
        assert_eq!(off, 0);
        let decoded =
            CallRequest::decode(read_vmo_slice(&buf, IN_OFF, CALL_IN_CAP, len).unwrap()).unwrap();
        assert_eq!(
            decoded.arg("body").and_then(Value::as_str),
            Some(large_body.as_str())
        );
    }

    #[test]
    fn dynamic_service_vmo_helpers_round_trip_service_desc_and_forwarded_call() {
        let mut buf = vec![0u8; TRANSFER_VMO_BYTES];
        let desc = ServiceDesc {
            name: String::from("telemetry_ext"),
            version: String::from("1.0.0"),
            description: String::from("Dynamic telemetry provider"),
            actions: vec![ActionDesc {
                name: String::from("ping"),
                description: String::from("Health check"),
                required_action: ActionMask::READ,
                params: vec![],
            }],
        };
        let encoded_desc = desc.encode().unwrap();
        let (off, len) = write_vmo_bytes(&mut buf, IN_OFF, CALL_IN_CAP, &encoded_desc).unwrap();
        assert_eq!(off, 0);
        let decoded_desc =
            ServiceDesc::decode(read_vmo_slice(&buf, IN_OFF, CALL_IN_CAP, len).unwrap()).unwrap();
        assert_eq!(decoded_desc, desc);

        let fwd = ForwardedCall {
            forward_id: 9,
            correlation_id: 100,
            caller_subject: SubjectId::new(DEFAULT_BOOT_GEN, 42),
            caller_is_admin: false,
            tick: 555,
            request: CallRequest {
                service: String::from("telemetry_ext"),
                action: String::from("ping"),
                resource: String::from("service:telemetry_ext"),
                args: vec![],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
        };
        let encoded_fwd = fwd.encode().unwrap();
        let (_, fwd_len) =
            write_vmo_bytes(&mut buf, FULL_OUT_OFF, FULL_OUT_CAP, &encoded_fwd).unwrap();
        let decoded_fwd = ForwardedCall::decode(
            read_vmo_slice(&buf, FULL_OUT_OFF, FULL_OUT_CAP, fwd_len).unwrap(),
        )
        .unwrap();
        assert_eq!(decoded_fwd, fwd);
    }
}
