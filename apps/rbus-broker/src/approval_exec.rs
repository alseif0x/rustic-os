// SPDX-License-Identifier: Apache-2.0
//! Exact-content approval queue, request-time `Stat.generation` / mission `review_digest`
//! precondition capture & verification, single-shot execution on approval, `once` /
//! `for_mission` / `deny` / `request_changes` decisions, and non-blocking `approval.wait`.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::{
    APPROVAL_WAIT_MAX_WAIT_S, APPROVAL_WAIT_RECOMMENDED_POLL_MS, ApprovalDecisionKind,
    ApprovalError, ApprovalPrecondition, ApprovalStatus, ExactApprovalRecord,
    MAX_APPROVAL_PREVIEW_LEN, NewExactApprovalParams, RunKind, path_within_scope,
    resolve_run_entry, sanitize_approval_text,
};
use rustic_rbus::{
    AuditOutcome, CallRequest, CallResponse, GrantId, RBusError, Value, normalize_workspace_path,
};
use rustic_sdk::vfs::{FileKind, VfsError};

use crate::approval_preview::{format_binary_preview, format_run_args_preview};
pub(crate) use crate::approval_schema::{
    canonical_call_hash, encode_precondition, register_approval_schema,
};
use crate::approval_schema::{
    encode_exact_summary, encode_list_summary, map_approval_error, optional_code_arg,
    optional_execute_arg, require_approval_id, ticket_call_bundle,
};
use crate::engine::{
    ApprovalRecord, BrokerEngine, BrokerFs, CallerContext, DEFAULT_APPROVAL_TTL_TICKS, ExecFailure,
    ExecSuccess, MAX_APPROVAL_ENTRIES, MAX_PENDING_APPROVALS_PER_SUBJECT, optional_str_arg,
};
use crate::mission::{MissionState, mission_vfs_path};
use crate::permission_ops::{
    compute_pinned_resource, extract_approval_full_content, parse_approval_show_window,
    slice_utf8_window,
};

/// Longest resource label a ticket carries for the approver.
const MAX_TICKET_LABEL_BYTES: usize = 1024;
/// Maximum UTF-8 bytes of a non-secret file payload preview snippet stored on the ticket.
const MAX_PREVIEW_CONTENT_SNIPPET: usize = MAX_APPROVAL_PREVIEW_LEN;

fn is_secret_bearing_call(req: &CallRequest, raw_path: &str) -> bool {
    if req.service == "keyring" {
        return true;
    }
    if req.service == "session"
        && matches!(
            req.action.as_str(),
            "login" | "unlock" | "set_password" | "create_user" | "verify_admin"
        )
    {
        return true;
    }
    if req.service == "vfs" && req.action == "vault_unlock" {
        return true;
    }
    if let Ok(norm) = normalize_workspace_path(raw_path)
        && (norm == "/vault" || norm.starts_with("/vault/") || norm == "/etc/shadow")
    {
        return true;
    }
    false
}

fn extract_agent_reason(req: &CallRequest) -> Option<String> {
    let raw = req
        .arg("agent_reason")
        .or_else(|| req.arg("reason"))
        .and_then(Value::as_str)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(String::from(trimmed))
    }
}

fn extract_net_host(req: &CallRequest) -> Option<String> {
    if req.service != "net" {
        return None;
    }
    let host = req.arg("host").and_then(Value::as_str)?.trim();
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

impl<F: BrokerFs> BrokerEngine<F> {
    fn stat_generation_or_zero(&mut self, path: &str) -> u64 {
        match self.fs.stat(path) {
            Ok(st) => st.generation,
            Err(_) => 0,
        }
    }

    fn resolve_vfs_precondition_path(
        &self,
        caller: CallerContext,
        raw_path: &str,
        req: &CallRequest,
        tick: u64,
    ) -> Option<String> {
        if let Ok((target, _, _)) =
            self.resolve_vfs_mission_target(caller, raw_path, req, false, tick)
        {
            return Some(target);
        }
        normalize_workspace_path(raw_path).ok()
    }

    fn resolve_elf_run_target(&self, req: &CallRequest) -> Option<(String, String)> {
        if req.service != "run" || req.action != "start" {
            return None;
        }
        if req.arg("kind").and_then(Value::as_str) != Some("elf") {
            return None;
        }
        let mid = req.arg("mission_id").and_then(Value::as_u64)?;
        let mission = self.missions.get(mid)?;
        let raw_entry = req.arg("entry").and_then(Value::as_str)?;
        let resolved_entry = resolve_run_entry(RunKind::Elf, &mission.scope, raw_entry).ok()?;
        let vfs_path = if path_within_scope(&resolved_entry, &mission.scope) {
            mission_vfs_path(mission.branch_id, &mission.scope, &resolved_entry)
                .unwrap_or_else(|_| resolved_entry.clone())
        } else {
            resolved_entry.clone()
        };
        Some((resolved_entry, vfs_path))
    }

    /// Captures the request-time state precondition (`Stat.generation` or mission
    /// `review_digest`) that must still match when the ticket is approved or executed.
    fn capture_precondition(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        raw_path: &str,
        tick: u64,
    ) -> Option<ApprovalPrecondition> {
        match (req.service.as_str(), req.action.as_str()) {
            ("vfs", "write" | "unlink" | "rmdir") => {
                let target = self.resolve_vfs_precondition_path(caller, raw_path, req, tick)?;
                let expected_generation = self.stat_generation_or_zero(&target);
                Some(ApprovalPrecondition::FileGeneration {
                    path: target,
                    expected_generation,
                })
            }
            ("vfs", "rename") => {
                let source_path =
                    self.resolve_vfs_precondition_path(caller, raw_path, req, tick)?;
                let raw_dest = req.arg("dest").and_then(Value::as_str)?;
                let dest_path = self.resolve_vfs_precondition_path(caller, raw_dest, req, tick)?;
                let source_generation = self.stat_generation_or_zero(&source_path);
                let dest_generation = self.stat_generation_or_zero(&dest_path);
                Some(ApprovalPrecondition::FileRename {
                    source_path,
                    source_generation,
                    dest_path,
                    dest_generation,
                })
            }
            ("run", "start") => {
                let (_, elf_vfs_path) = self.resolve_elf_run_target(req)?;
                let expected_generation = self.stat_generation_or_zero(&elf_vfs_path);
                Some(ApprovalPrecondition::FileGeneration {
                    path: elf_vfs_path,
                    expected_generation,
                })
            }
            ("mission", "merge") => {
                let caller_sid = self.active_agent_session_id(caller.subject);
                let mission = self
                    .missions
                    .resolve_request_target_for_session(
                        req,
                        caller.subject,
                        caller_sid,
                        caller.is_admin,
                    )?
                    .clone();
                match &mission.state {
                    MissionState::Submitted {
                        digest,
                        frozen_branch_generation,
                    } => Some(ApprovalPrecondition::MissionReviewDigest {
                        mission_id: mission.id,
                        review_digest: digest.clone(),
                        frozen_generation: Some(*frozen_branch_generation),
                    }),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// Re-verifies a stored [`ApprovalPrecondition`] against current live filesystem/mission state.
    pub(crate) fn verify_precondition(&mut self, pre: &ApprovalPrecondition) -> Result<(), String> {
        match pre {
            ApprovalPrecondition::FileGeneration {
                path,
                expected_generation,
            } => {
                let live_gen = self.stat_generation_or_zero(path);
                if live_gen != *expected_generation {
                    return Err(format!(
                        "file {path} generation changed {expected_generation} -> {live_gen}"
                    ));
                }
                Ok(())
            }
            ApprovalPrecondition::FileRename {
                source_path,
                source_generation,
                dest_path,
                dest_generation,
            } => {
                let live_src = self.stat_generation_or_zero(source_path);
                if live_src != *source_generation {
                    return Err(format!(
                        "source {source_path} generation changed {source_generation} -> {live_src}"
                    ));
                }
                let live_dst = self.stat_generation_or_zero(dest_path);
                if live_dst != *dest_generation {
                    return Err(format!(
                        "dest {dest_path} generation changed {dest_generation} -> {live_dst}"
                    ));
                }
                Ok(())
            }
            ApprovalPrecondition::MissionReviewDigest {
                mission_id,
                review_digest,
                frozen_generation,
            } => {
                let Some(mission) = self.missions.get(*mission_id).cloned() else {
                    return Err(format!("mission {mission_id} no longer exists"));
                };
                match &mission.state {
                    MissionState::Submitted {
                        digest,
                        frozen_branch_generation,
                    } => {
                        if digest != review_digest {
                            return Err(format!("mission {mission_id} review digest changed"));
                        }
                        if let Some(exp_gen) = frozen_generation
                            && *frozen_branch_generation != *exp_gen
                        {
                            return Err(format!(
                                "mission {mission_id} frozen generation changed {exp_gen} -> {frozen_branch_generation}"
                            ));
                        }
                        if let Ok(st) = self.fs.branch_info(mission.branch_id)
                            && let Some(exp_gen) = frozen_generation
                            && st.info.generation != *exp_gen
                        {
                            return Err(format!(
                                "mission {mission_id} branch generation changed {exp_gen} -> {}",
                                st.info.generation
                            ));
                        }
                        Ok(())
                    }
                    other => Err(format!(
                        "mission {mission_id} is not submitted (state={})",
                        other.as_str()
                    )),
                }
            }
        }
    }

    /// Builds a concise, human-readable, secret-safe preview of what an approval ticket will do.
    fn build_approval_preview(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        label: &str,
        raw_path: &str,
        tick: u64,
    ) -> String {
        if is_secret_bearing_call(req, raw_path) {
            if req.service == "keyring" {
                let app = req.arg("app").and_then(Value::as_str).unwrap_or("?");
                let key = req.arg("key").and_then(Value::as_str).unwrap_or("?");
                return format!(
                    "keyring.{} app={app} key={key} [secret redacted]",
                    req.action
                );
            }
            return format!("{}.{} [secret redacted]", req.service, req.action);
        }

        match (req.service.as_str(), req.action.as_str()) {
            ("vfs", "write") => {
                let target = self
                    .resolve_vfs_precondition_path(caller, raw_path, req, tick)
                    .unwrap_or_else(|| String::from(raw_path));
                let append = req.arg("append").and_then(Value::as_bool).unwrap_or(false);
                let data = match req.arg("content") {
                    Some(Value::Str(s)) => Some(s.as_bytes()),
                    Some(Value::Bytes(b)) => Some(b.as_slice()),
                    _ => None,
                };
                let new_len = data.map_or(0, <[u8]>::len);
                let status_str = match self.fs.stat(&target) {
                    Ok(st) if st.kind == FileKind::File => {
                        if append {
                            format!(
                                "append overwrite=true gen={} {}B+{}B",
                                st.generation, st.size, new_len
                            )
                        } else {
                            format!(
                                "overwrite=true gen={} {}B->{}B",
                                st.generation, st.size, new_len
                            )
                        }
                    }
                    Ok(_) => String::from("overwrite=dir"),
                    Err(VfsError::NotFound) => format!("overwrite=false new {}B", new_len),
                    Err(_) => format!("write {}B", new_len),
                };
                let snippet = match data {
                    Some(bytes) => match core::str::from_utf8(bytes) {
                        Ok(text) => {
                            let clean = sanitize_approval_text(text, MAX_PREVIEW_CONTENT_SNIPPET);
                            if text.len() > MAX_PREVIEW_CONTENT_SNIPPET {
                                format!(" content=\"{clean}...\"")
                            } else {
                                format!(" content=\"{clean}\"")
                            }
                        }
                        Err(_) => format!(" content={}", format_binary_preview(bytes, 32)),
                    },
                    None => String::new(),
                };
                format!("write {target} [{status_str}]{snippet}")
            }
            ("vfs", "unlink" | "rmdir") => {
                let target = self
                    .resolve_vfs_precondition_path(caller, raw_path, req, tick)
                    .unwrap_or_else(|| String::from(raw_path));
                match self.fs.stat(&target) {
                    Ok(st) => format!(
                        "{} {target} [exists gen={} {}B]",
                        req.action, st.generation, st.size
                    ),
                    Err(_) => format!("{} {target} [missing]", req.action),
                }
            }
            ("vfs", "rename") => {
                let src = self
                    .resolve_vfs_precondition_path(caller, raw_path, req, tick)
                    .unwrap_or_else(|| String::from(raw_path));
                let raw_dst = req.arg("dest").and_then(Value::as_str).unwrap_or("?");
                let dst = self
                    .resolve_vfs_precondition_path(caller, raw_dst, req, tick)
                    .unwrap_or_else(|| String::from(raw_dst));
                let src_gen = self.stat_generation_or_zero(&src);
                let dst_gen = self.stat_generation_or_zero(&dst);
                let overwrite = dst_gen > 0;
                format!(
                    "rename {src} (gen={src_gen}) -> {dst} [overwrite={overwrite} dst_gen={dst_gen}]"
                )
            }
            ("net", action) => {
                let host = req.arg("host").and_then(Value::as_str).unwrap_or("-");
                let port = req.arg("port").and_then(Value::as_u64).unwrap_or(443);
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("/");
                let forced_ip = req
                    .arg("ip")
                    .or_else(|| req.arg("ip6"))
                    .or_else(|| req.arg("server_ip"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let body_len = match req.arg("body").or_else(|| req.arg("message")) {
                    Some(Value::Str(s)) => s.len(),
                    Some(Value::Bytes(b)) => b.len(),
                    _ => 0,
                };
                let mut out = format!("net.{action} dest={host}:{port}{path}");
                if let Some(ip) = forced_ip {
                    out.push_str(&format!(" ip={ip}"));
                }
                if body_len > 0 {
                    out.push_str(&format!(" body={body_len}B"));
                }
                out
            }
            ("mission", "merge") => {
                let caller_sid = self.active_agent_session_id(caller.subject);
                if let Some(m) = self
                    .missions
                    .resolve_request_target_for_session(
                        req,
                        caller.subject,
                        caller_sid,
                        caller.is_admin,
                    )
                    .cloned()
                {
                    let changes = self.fs.branch_changes(m.branch_id).map_or(0, |c| c.len());
                    let dig = m.review_digest.as_deref().unwrap_or("-");
                    let dig_prefix = &dig[..dig.len().min(12)];
                    format!(
                        "mission.merge mission={} scope={} state={} changes={} digest={dig_prefix}",
                        m.id,
                        m.scope,
                        m.state.as_str(),
                        changes
                    )
                } else {
                    format!("mission.merge {label}")
                }
            }
            ("run", "start") => {
                let mid = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(0);
                let kind = req.arg("kind").and_then(Value::as_str).unwrap_or("?");
                let entry = req.arg("entry").and_then(Value::as_str).unwrap_or("?");
                let args_str = format_run_args_preview(req.arg("args"));
                if let Some((resolved_entry, elf_vfs_path)) = self.resolve_elf_run_target(req) {
                    let file_gen = self.stat_generation_or_zero(&elf_vfs_path);
                    format!(
                        "run.start kind={kind} mission={mid} entry={resolved_entry} gen={file_gen} args={args_str}"
                    )
                } else {
                    format!("run.start kind={kind} mission={mid} entry={entry} args={args_str}")
                }
            }
            _ => format!("{}.{} {label}", req.service, req.action),
        }
    }

    /// Finds a live approved ticket authorizing `req` (either an exact `ApprovedOnce` ticket
    /// whose digest & precondition still match, or a live `ApprovedForMission` ticket whose
    /// mission is still active and covers this call's scope).
    ///
    /// Returns `Ok(Some((idx, is_once)))` when authorized, `Ok(None)` when confirmation is still
    /// required, or `Err(Conflict / precondition_failed)` when an approved `Once` ticket matched
    /// the exact request but live file/mission state diverged since request time.
    pub(crate) fn find_approved_ticket_checked(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        label: &str,
        raw_path: &str,
        grants: &[GrantId],
        tick: u64,
    ) -> Result<Option<(usize, bool)>, ExecFailure> {
        let subject = caller.subject;
        let caller_session_id = self.active_agent_session_id(subject);

        // 1. Check exact single-shot `ApprovedOnce` tickets first.
        let has_once_candidate = self.approvals.iter().any(|rec| {
            rec.exact.status == ApprovalStatus::ApprovedOnce
                && rec.is_live(tick)
                && rec.exact.subject == subject
                && rec.exact.session_id == caller_session_id
                && rec.exact.resource == label
                && rec.grants == grants
        });
        if has_once_candidate && let Ok((_, call, digest)) = ticket_call_bundle(req) {
            let digest_hex = rustic_agent::hex_encode_digest(&digest);
            if let Some(idx) = self.approvals.iter().position(|rec| {
                rec.exact.status == ApprovalStatus::ApprovedOnce
                    && rec.is_live(tick)
                    && rec.exact.subject == subject
                    && rec.exact.session_id == caller_session_id
                    && rec.exact.resource == label
                    && rec.grants == grants
                    && rec.call == call
                    && rec.exact.request_digest_hex == digest_hex
            }) {
                let pre = self.approvals[idx].exact.precondition.clone();
                if let Some(ref precondition) = pre
                    && let Err(reason) = self.verify_precondition(precondition)
                {
                    self.approvals[idx].mark_precondition_failed(tick, Some(&reason));
                    return Err(ExecFailure::with_detail(
                        RBusError::Conflict,
                        "precondition_failed",
                    ));
                }
                return Ok(Some((idx, true)));
            }
        }

        // 2. Check standing `ApprovedForMission { mission_id }` tickets.
        let req_host = extract_net_host(req);
        let req_pinned = compute_pinned_resource(req, label, raw_path);
        let req_mission_arg = req
            .arg("mission_id")
            .and_then(Value::as_u64)
            .filter(|&id| id > 0);
        let req_norm_path = if matches!(req.service.as_str(), "vfs" | "snap" | "index" | "workflow")
        {
            normalize_workspace_path(raw_path).ok()
        } else {
            None
        };

        let mut stale_indices = Vec::new();
        let mut matched_idx = None;
        for (idx, rec) in self.approvals.iter().enumerate() {
            let ApprovalStatus::ApprovedForMission { mission_id } = rec.exact.status else {
                continue;
            };
            if !rec.is_live(tick) {
                continue;
            }
            if rec.exact.subject != subject
                || rec.exact.session_id != caller_session_id
                || rec.exact.service != req.service
                || rec.exact.action != req.action
                || rec.grants != grants
                || rec.pinned_resource != req_pinned
            {
                continue;
            }
            // Mission MUST still be active, non-expired, and owned by caller.
            let Some(mission) = self.missions.get(mission_id) else {
                stale_indices.push(idx);
                continue;
            };
            if !mission.state.is_active()
                || mission.is_expired(tick)
                || !self.caller_owns_mission(caller, mission)
            {
                stale_indices.push(idx);
                continue;
            }
            if let Some(arg_mid) = req_mission_arg
                && arg_mid != mission_id
            {
                continue;
            }
            if let Some(ref norm) = req_norm_path {
                let in_branch_root = norm.starts_with(&mission.branch_root());
                if !in_branch_root && !path_within_scope(norm, &mission.scope) {
                    continue;
                }
            }
            if let Some(ref pinned_host) = rec.net_host
                && req_host.as_deref() != Some(pinned_host.as_str())
            {
                continue;
            }
            if req.service == "run" && rec.exact.resource != label {
                continue;
            }
            matched_idx = Some(idx);
            break;
        }
        for idx in stale_indices {
            self.approvals[idx].close();
        }
        if let Some(idx) = matched_idx
            && req.service == "run"
            && let Some(pre) = self.approvals[idx].exact.precondition.clone()
            && let Err(reason) = self.verify_precondition(&pre)
        {
            self.approvals[idx].mark_precondition_failed(tick, Some(&reason));
            return Err(ExecFailure::with_detail(
                RBusError::Conflict,
                "precondition_failed",
            ));
        }
        Ok(matched_idx.map(|idx| (idx, false)))
    }

    /// Queues (or deduplicates) a pending exact-content approval ticket capturing the full
    /// canonical `CallRequest`, SHA-256 digest, short confirmation code, preview, separated
    /// untrusted `agent_reason`, and request-time precondition.
    pub(crate) fn enqueue_pending_approval(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        label: &str,
        raw_path: &str,
        grants: Vec<GrantId>,
        tick: u64,
    ) -> Result<u64, ExecFailure> {
        let (canonical_req, call, digest) = ticket_call_bundle(req)?;
        if label.len() > MAX_TICKET_LABEL_BYTES {
            return Err(ExecFailure::with_detail(
                RBusError::TooLarge,
                "label_too_long_to_approve",
            ));
        }
        let subject = caller.subject;
        let caller_session = self.agent_sessions.active_for_subject(subject);
        let caller_session_id = caller_session.map(|s| s.id);
        let session_expires_cap = caller_session.map(|s| s.expires_tick);

        // Check for an existing live Pending ticket for this exact call.
        let dup_idx = self.approvals.iter().position(|rec| {
            rec.exact.subject == subject
                && rec.exact.session_id == caller_session_id
                && rec.is_live(tick)
                && rec.exact.status == ApprovalStatus::Pending
                && rec.exact.resource == label
                && rec.call == call
        });
        if let Some(idx) = dup_idx {
            let pre = self.approvals[idx].exact.precondition.clone();
            let pre_still_valid = match pre {
                Some(ref precondition) => self.verify_precondition(precondition).is_ok(),
                None => true,
            };
            if pre_still_valid {
                self.approvals[idx].grants = grants;
                return Ok(self.approvals[idx].exact.id);
            }
            // Live state changed since the old pending ticket was queued; invalidate stale ticket
            // so the caller gets a fresh ticket capturing the new precondition.
            self.approvals[idx].mark_precondition_failed(tick, Some("stale_before_review"));
        }

        let live_subject_count = self
            .approvals
            .iter()
            .filter(|rec| {
                rec.exact.subject == subject
                    && rec.exact.session_id == caller_session_id
                    && rec.is_live(tick)
            })
            .count();
        if live_subject_count >= MAX_PENDING_APPROVALS_PER_SUBJECT {
            return Err(ExecFailure::with_detail(
                RBusError::Full,
                "too_many_pending_approvals",
            ));
        }
        if self.approvals.len() >= MAX_APPROVAL_ENTRIES {
            let oldest_done = self
                .approvals
                .iter()
                .position(|rec| !rec.is_live(tick))
                .ok_or_else(|| ExecFailure::with_detail(RBusError::Full, "approval_queue_full"))?;
            self.approvals.remove(oldest_done);
        }

        let precondition = self.capture_precondition(caller, req, raw_path, tick);
        let preview = self.build_approval_preview(caller, req, label, raw_path, tick);
        let agent_reason = extract_agent_reason(req);
        let net_host = extract_net_host(req);
        let pinned_resource = compute_pinned_resource(req, label, raw_path);

        let id = self.next_approval_id;
        self.next_approval_id = self.next_approval_id.saturating_add(1);
        let default_exp = tick.saturating_add(DEFAULT_APPROVAL_TTL_TICKS);
        let expires_tick = session_expires_cap.map_or(default_exp, |cap| default_exp.min(cap));

        let exact = ExactApprovalRecord::new(NewExactApprovalParams {
            id,
            session_id: caller_session_id,
            subject,
            service: req.service.clone(),
            action: req.action.clone(),
            resource: String::from(label),
            request_digest: digest,
            preview,
            agent_reason,
            precondition,
            created_tick: tick,
            expires_tick,
        });
        self.approvals.push(ApprovalRecord {
            exact,
            call,
            stored_request: Some(canonical_req),
            grants,
            orig_idempotency_key: req.idempotency_key,
            net_host,
            pinned_resource,
            permission_spec: None,
        });
        Ok(id)
    }

    /// Records the executed audit sequence on an approval ticket consumed via caller retry.
    pub(crate) fn mark_approval_executed_audit(&mut self, id: u64, audit_seq: u64) {
        if let Some(rec) = self.approvals.iter_mut().find(|r| r.exact.id == id)
            && rec.exact.executed_audit_seq.is_none()
        {
            rec.exact.executed_audit_seq = Some(audit_seq);
        }
    }

    /// Closes unfinished tickets that `ended` selects and wipes their stored payloads.
    pub(crate) fn close_approvals(&mut self, ended: impl Fn(&ApprovalRecord) -> bool) {
        for rec in &mut self.approvals {
            if rec.exact.status.is_active() && ended(rec) {
                rec.close();
            }
        }
    }

    /// Immediately closes any `ApprovedForMission` (or mission-precondition) tickets bound to `mission_id`.
    pub(crate) fn close_approvals_for_mission(&mut self, mission_id: u64) {
        self.close_approvals(|ticket| {
            ticket.exact.status.mission_id() == Some(mission_id)
                || ticket
                    .exact
                    .precondition
                    .as_ref()
                    .and_then(ApprovalPrecondition::mission_id)
                    == Some(mission_id)
        });
    }

    /// Updates pending `mission.merge` approval tickets for `mission_id` when changes are requested.
    pub(crate) fn resolve_merge_approvals_request_changes(
        &mut self,
        mission_id: u64,
        tick: u64,
        comment: Option<&str>,
    ) {
        for rec in &mut self.approvals {
            if rec.exact.status.is_active()
                && rec.exact.service == "mission"
                && rec.exact.action == "merge"
                && rec
                    .exact
                    .precondition
                    .as_ref()
                    .and_then(ApprovalPrecondition::mission_id)
                    == Some(mission_id)
            {
                let _ = rec.exact.request_changes_with_comment(tick, comment);
                rec.drop_secret_payload();
            }
        }
    }

    pub(crate) fn exec_approval_list(
        &self,
        caller: CallerContext,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::simple(RBusError::Denied, "admin_required"));
        }
        let entries = self
            .approvals
            .iter()
            .map(|rec| encode_list_summary(&rec.exact, tick))
            .collect();
        let payload = Value::Map(vec![(String::from("entries"), Value::List(entries))]);
        Ok((None, payload, String::from("service:approval")))
    }

    pub(crate) fn exec_approval_show(
        &self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::simple(RBusError::Denied, "admin_required"));
        }
        let id = require_approval_id(req)?;
        let (offset, max_bytes) = parse_approval_show_window(req)?;
        let rec = self
            .approvals
            .iter()
            .find(|r| r.exact.id == id)
            .ok_or_else(|| ExecFailure::simple(RBusError::NotFound, "approval_not_found"))?;
        let full = extract_approval_full_content(rec);
        let content_bytes = full.len() as u64;
        let (slice, next_offset, truncated) = slice_utf8_window(&full, offset, max_bytes);
        let Value::Map(mut fields) = encode_exact_summary(&rec.exact, tick) else {
            unreachable!();
        };
        fields.push((
            String::from("content_preview"),
            Value::Str(String::from(slice)),
        ));
        fields.push((
            String::from("full_content"),
            Value::Str(String::from(slice)),
        ));
        fields.push((String::from("content_bytes"), Value::U64(content_bytes)));
        fields.push((String::from("offset"), Value::U64(offset as u64)));
        fields.push((String::from("next_offset"), Value::U64(next_offset as u64)));
        fields.push((String::from("truncated"), Value::Bool(truncated)));
        Ok((None, Value::Map(fields), format!("approval:{id}")))
    }

    pub(crate) fn exec_approval_wait(
        &self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let id = require_approval_id(req)?;
        let rec = self
            .approvals
            .iter()
            .find(|r| r.exact.id == id)
            .ok_or_else(|| ExecFailure::simple(RBusError::NotFound, "approval_not_found"))?;
        if !caller.is_admin {
            let caller_sid = self.active_agent_session_id(caller.subject);
            if rec.exact.subject != caller.subject || rec.exact.session_id != caller_sid {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "approval_owner_mismatch",
                ));
            }
        }
        let eff = rec.exact.effective_status(tick);
        let resolved = eff.is_resolved();
        let poll_ms = if resolved {
            0
        } else {
            APPROVAL_WAIT_RECOMMENDED_POLL_MS
        };
        let payload = Value::Map(vec![
            (String::from("id"), Value::U64(rec.exact.id)),
            (
                String::from("state"),
                Value::Str(String::from(eff.legacy_state_str())),
            ),
            (
                String::from("status"),
                Value::Str(String::from(eff.as_str())),
            ),
            (String::from("resolved"), Value::Bool(resolved)),
            (
                String::from("decision"),
                rec.exact
                    .decision_kind
                    .map_or(Value::Null, |d| Value::Str(String::from(d.as_str()))),
            ),
            (
                String::from("comment"),
                rec.exact
                    .decision_comment
                    .as_ref()
                    .map_or(Value::Null, |c| Value::Str(c.clone())),
            ),
            (
                String::from("mission_id"),
                eff.mission_id()
                    .or_else(|| rec.exact.decision_kind.and_then(|d| d.mission_id()))
                    .or_else(|| rec.exact.precondition.as_ref().and_then(|p| p.mission_id()))
                    .map_or(Value::Null, Value::U64),
            ),
            (
                String::from("executed_audit_seq"),
                rec.exact.executed_audit_seq.map_or(Value::Null, Value::U64),
            ),
            (
                String::from("expires_tick"),
                Value::U64(rec.exact.expires_tick),
            ),
            (String::from("recommended_poll_ms"), Value::U64(poll_ms)),
            (
                String::from("max_wait_s"),
                Value::U64(APPROVAL_WAIT_MAX_WAIT_S),
            ),
        ]);
        Ok((None, payload, format!("approval:{id}")))
    }

    pub(crate) fn exec_approval_approve(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::simple(RBusError::Denied, "admin_required"));
        }
        let id = require_approval_id(req)?;
        let raw_mode = optional_str_arg(req, "mode")?.unwrap_or("once");
        let mission_id = req.arg("mission_id").and_then(Value::as_u64);
        let decision = ApprovalDecisionKind::parse(raw_mode, mission_id)
            .map_err(|e| ExecFailure::with_detail(map_approval_error(e), e.as_str()))?;
        if !matches!(
            decision,
            ApprovalDecisionKind::Once | ApprovalDecisionKind::ForMission { .. }
        ) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                ApprovalError::InvalidDecisionMode.as_str(),
            ));
        }
        let execute = optional_execute_arg(req)?;
        let code = optional_code_arg(req)?;
        let comment = optional_str_arg(req, "comment")?;
        self.apply_approval_decision(Some(id), decision, mission_id, code, execute, comment, tick)
    }

    pub(crate) fn exec_approval_deny(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::simple(RBusError::Denied, "admin_required"));
        }
        let id = require_approval_id(req)?;
        let raw_mode = optional_str_arg(req, "mode")?.unwrap_or("deny");
        let mission_id = req.arg("mission_id").and_then(Value::as_u64);
        let decision = ApprovalDecisionKind::parse(raw_mode, mission_id)
            .map_err(|e| ExecFailure::with_detail(map_approval_error(e), e.as_str()))?;
        if !matches!(
            decision,
            ApprovalDecisionKind::Deny | ApprovalDecisionKind::RequestChanges
        ) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                ApprovalError::InvalidDecisionMode.as_str(),
            ));
        }
        let code = optional_code_arg(req)?;
        let comment = optional_str_arg(req, "comment")?;
        self.apply_approval_decision(Some(id), decision, mission_id, code, false, comment, tick)
    }

    pub(crate) fn exec_approval_decide_exact(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::simple(RBusError::Denied, "admin_required"));
        }
        let id = req.arg("id").and_then(Value::as_u64).filter(|&v| v > 0);
        let raw_mode = optional_str_arg(req, "mode")?.ok_or_else(|| {
            ExecFailure::with_detail(
                RBusError::Invalid,
                ApprovalError::InvalidDecisionMode.as_str(),
            )
        })?;
        let mission_id = req.arg("mission_id").and_then(Value::as_u64);
        let decision = ApprovalDecisionKind::parse(raw_mode, mission_id)
            .map_err(|e| ExecFailure::with_detail(map_approval_error(e), e.as_str()))?;
        if id.is_none() && decision != ApprovalDecisionKind::RequestChanges {
            return Err(ExecFailure::simple(RBusError::Invalid, "missing_id"));
        }
        let execute = optional_execute_arg(req)?;
        let code = optional_code_arg(req)?;
        let comment = optional_str_arg(req, "comment")?;
        self.apply_approval_decision(id, decision, mission_id, code, execute, comment, tick)
    }

    pub(crate) fn exec_approval_execute(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::simple(RBusError::Denied, "admin_required"));
        }
        let id = require_approval_id(req)?;
        let code = optional_code_arg(req)?;
        let comment = optional_str_arg(req, "comment")?;
        let rec_idx = self
            .approvals
            .iter()
            .position(|r| r.exact.id == id)
            .ok_or_else(|| ExecFailure::simple(RBusError::NotFound, "approval_not_found"))?;
        if let Some(candidate) = code {
            self.approvals[rec_idx]
                .exact
                .verify_short_code(candidate)
                .map_err(|e| ExecFailure::with_detail(map_approval_error(e), e.as_str()))?;
        }
        if self.approvals[rec_idx].exact.status == ApprovalStatus::Executed
            || self.approvals[rec_idx].exact.executed_audit_seq.is_some()
        {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                ApprovalError::AlreadyExecuted.as_str(),
            ));
        }
        if self.approvals[rec_idx].exact.status == ApprovalStatus::Pending {
            return self.apply_approval_decision(
                Some(id),
                ApprovalDecisionKind::Once,
                None,
                code,
                true,
                comment,
                tick,
            );
        }
        if !matches!(
            self.approvals[rec_idx].exact.status,
            ApprovalStatus::ApprovedOnce | ApprovalStatus::ApprovedForMission { .. }
        ) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                ApprovalError::NotApproved.as_str(),
            ));
        }
        self.execute_stored_ticket(rec_idx, tick)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_approval_decision(
        &mut self,
        id_opt: Option<u64>,
        decision: ApprovalDecisionKind,
        mission_id_arg: Option<u64>,
        code: Option<&str>,
        execute: bool,
        comment: Option<&str>,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        // Direct `request_changes` without a ticket ID reopens the named submitted mission.
        if id_opt.is_none() && decision == ApprovalDecisionKind::RequestChanges {
            let mid = mission_id_arg.filter(|&m| m > 0).ok_or_else(|| {
                ExecFailure::with_detail(
                    RBusError::Invalid,
                    ApprovalError::InvalidMissionId.as_str(),
                )
            })?;
            let m = self.reopen_submitted_mission_with_comment(mid, comment, tick)?;
            self.resolve_merge_approvals_request_changes(mid, tick, comment);
            let payload = Value::Map(vec![
                (String::from("mission_id"), Value::U64(m.id)),
                (
                    String::from("mission_state"),
                    Value::Str(String::from(m.state.as_str())),
                ),
                (
                    String::from("decision"),
                    Value::Str(String::from("request_changes")),
                ),
                (
                    String::from("decision_comment"),
                    if m.comment.is_empty() {
                        Value::Null
                    } else {
                        Value::Str(m.comment)
                    },
                ),
            ]);
            return Ok((None, payload, format!("mission:{mid}")));
        }

        let id = id_opt.ok_or_else(|| ExecFailure::simple(RBusError::Invalid, "missing_id"))?;
        let rec_idx = self
            .approvals
            .iter()
            .position(|r| r.exact.id == id)
            .ok_or_else(|| ExecFailure::simple(RBusError::NotFound, "approval_not_found"))?;

        if let Some(candidate) = code {
            self.approvals[rec_idx]
                .exact
                .verify_short_code(candidate)
                .map_err(|e| ExecFailure::with_detail(map_approval_error(e), e.as_str()))?;
        }

        match decision {
            ApprovalDecisionKind::Once | ApprovalDecisionKind::ForMission { .. } => {
                if self.approvals[rec_idx].exact.status == ApprovalStatus::Executed {
                    return Err(ExecFailure::with_detail(
                        RBusError::Invalid,
                        ApprovalError::AlreadyExecuted.as_str(),
                    ));
                }
                if self.approvals[rec_idx].exact.status != ApprovalStatus::Pending {
                    return Err(ExecFailure::simple(
                        RBusError::Invalid,
                        ApprovalError::NotPending.as_str(),
                    ));
                }
                // Verify owning agent session is still active.
                let session_inactive =
                    self.approvals[rec_idx].exact.session_id.is_some_and(|sid| {
                        self.agent_sessions
                            .get(sid)
                            .is_none_or(|s| !s.is_active() || s.is_expired_at(tick))
                    }) || self
                        .agent_sessions
                        .is_subject_stopping(self.approvals[rec_idx].exact.subject);
                if session_inactive {
                    self.approvals[rec_idx].close();
                    return Err(ExecFailure::simple(
                        RBusError::Revoked,
                        "agent_session_inactive",
                    ));
                }
                if tick >= self.approvals[rec_idx].exact.expires_tick {
                    self.approvals[rec_idx].expire(tick);
                    return Err(ExecFailure::simple(
                        RBusError::Expired,
                        ApprovalError::Expired.as_str(),
                    ));
                }
                // Verify all grants that asked for confirmation are still live.
                let grants_live = self.approvals[rec_idx]
                    .grants
                    .iter()
                    .all(|&gid| self.authority.is_grant_live(gid, tick));
                if !grants_live {
                    self.approvals[rec_idx].close();
                    return Err(ExecFailure::with_detail(
                        RBusError::Revoked,
                        "grant_no_longer_live",
                    ));
                }
                // If `for_mission`, validate target mission is active and belongs to the ticket owner.
                let mission_expires_cap =
                    if let ApprovalDecisionKind::ForMission { mission_id } = decision {
                        let ticket_subj = self.approvals[rec_idx].exact.subject;
                        let ticket_sid = self.approvals[rec_idx].exact.session_id;
                        let Some(m) = self.missions.get(mission_id) else {
                            return Err(ExecFailure::with_detail(
                                RBusError::NotFound,
                                "mission_not_found",
                            ));
                        };
                        if !m.state.is_active() || m.is_expired(tick) {
                            return Err(ExecFailure::with_detail(
                                RBusError::Invalid,
                                "mission_not_active",
                            ));
                        }
                        if m.owner() != ticket_subj || m.session_id != ticket_sid {
                            return Err(ExecFailure::with_detail(
                                RBusError::Denied,
                                "mission_owner_mismatch",
                            ));
                        }
                        m.expires_tick
                    } else {
                        None
                    };

                // Re-verify request-time precondition (`Stat.generation` / `review_digest`).
                let pre = self.approvals[rec_idx].exact.precondition.clone();
                if let Some(ref precondition) = pre
                    && let Err(reason) = self.verify_precondition(precondition)
                {
                    self.approvals[rec_idx].mark_precondition_failed(tick, Some(&reason));
                    return Err(ExecFailure::with_detail(
                        RBusError::Conflict,
                        "precondition_failed",
                    ));
                }

                // Apply state transition.
                match decision {
                    ApprovalDecisionKind::Once => {
                        self.approvals[rec_idx]
                            .exact
                            .approve_once(tick, comment)
                            .map_err(|e| {
                                ExecFailure::with_detail(map_approval_error(e), e.as_str())
                            })?;
                    }
                    ApprovalDecisionKind::ForMission { mission_id } => {
                        if let Some(cap) = mission_expires_cap {
                            self.approvals[rec_idx].exact.expires_tick =
                                self.approvals[rec_idx].exact.expires_tick.min(cap);
                        }
                        self.approvals[rec_idx]
                            .exact
                            .approve_for_mission(mission_id, tick, comment)
                            .map_err(|e| {
                                ExecFailure::with_detail(map_approval_error(e), e.as_str())
                            })?;
                    }
                    _ => unreachable!(),
                }

                if self.approvals[rec_idx].permission_spec.is_some() {
                    return self.execute_permission_grant_ticket(rec_idx, decision, tick);
                }

                if execute {
                    return self.execute_stored_ticket(rec_idx, tick);
                }
                let payload = encode_exact_summary(&self.approvals[rec_idx].exact, tick);
                Ok((None, payload, format!("approval:{id}")))
            }
            ApprovalDecisionKind::Deny => {
                self.approvals[rec_idx]
                    .exact
                    .deny_with_comment(tick, comment)
                    .map_err(|e| ExecFailure::with_detail(map_approval_error(e), e.as_str()))?;
                self.approvals[rec_idx].drop_secret_payload();
                let payload = encode_exact_summary(&self.approvals[rec_idx].exact, tick);
                Ok((None, payload, format!("approval:{id}")))
            }
            ApprovalDecisionKind::RequestChanges => {
                if !self.approvals[rec_idx].exact.status.is_active() {
                    return Err(ExecFailure::simple(
                        RBusError::Invalid,
                        ApprovalError::AlreadyFinal.as_str(),
                    ));
                }
                let target_mid = mission_id_arg
                    .filter(|&m| m > 0)
                    .or_else(|| {
                        self.approvals[rec_idx]
                            .exact
                            .precondition
                            .as_ref()
                            .and_then(ApprovalPrecondition::mission_id)
                    })
                    .or_else(|| {
                        self.approvals[rec_idx]
                            .stored_request
                            .as_ref()
                            .and_then(|r| r.arg("mission_id"))
                            .and_then(Value::as_u64)
                            .filter(|&m| m > 0)
                    })
                    .or_else(|| {
                        self.approvals[rec_idx]
                            .exact
                            .session_id
                            .and_then(|sid| self.agent_sessions.get(sid))
                            .and_then(|s| s.active_mission_id)
                    })
                    .ok_or_else(|| {
                        ExecFailure::with_detail(
                            RBusError::Invalid,
                            ApprovalError::InvalidMissionId.as_str(),
                        )
                    })?;

                let reopened =
                    self.reopen_submitted_mission_with_comment(target_mid, comment, tick)?;
                self.approvals[rec_idx]
                    .exact
                    .request_changes_with_comment(tick, comment)
                    .map_err(|e| ExecFailure::with_detail(map_approval_error(e), e.as_str()))?;
                self.approvals[rec_idx].drop_secret_payload();

                let Value::Map(mut fields) =
                    encode_exact_summary(&self.approvals[rec_idx].exact, tick)
                else {
                    unreachable!();
                };
                fields.push((String::from("reopened_mission_id"), Value::U64(reopened.id)));
                fields.push((
                    String::from("mission_state"),
                    Value::Str(String::from(reopened.state.as_str())),
                ));
                Ok((None, Value::Map(fields), format!("approval:{id}")))
            }
        }
    }

    /// Re-verifies expiry, session liveness, canonical digest, live grants, and precondition,
    /// then executes the exact stored `CallRequest` ONCE and records its `executed_audit_seq`.
    fn execute_stored_ticket(
        &mut self,
        rec_idx: usize,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let id = self.approvals[rec_idx].exact.id;
        if tick >= self.approvals[rec_idx].exact.expires_tick {
            self.approvals[rec_idx].expire(tick);
            return Err(ExecFailure::simple(
                RBusError::Expired,
                ApprovalError::Expired.as_str(),
            ));
        }
        let subject = self.approvals[rec_idx].exact.subject;
        let session_id = self.approvals[rec_idx].exact.session_id;
        let session_inactive = session_id.is_some_and(|sid| {
            self.agent_sessions
                .get(sid)
                .is_none_or(|s| !s.is_active() || s.is_expired_at(tick))
        }) || self.agent_sessions.is_subject_stopping(subject);
        if session_inactive {
            self.approvals[rec_idx].close();
            return Err(ExecFailure::simple(
                RBusError::Revoked,
                "agent_session_inactive",
            ));
        }

        if self.approvals[rec_idx].permission_spec.is_some() {
            let decision = self.approvals[rec_idx]
                .exact
                .decision_kind
                .unwrap_or(ApprovalDecisionKind::Once);
            return self.execute_permission_grant_ticket(rec_idx, decision, tick);
        }

        let stored_req = self.approvals[rec_idx]
            .stored_request
            .clone()
            .ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Invalid, "stored_request_unavailable")
            })?;
        if stored_req.service == "approval" {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "recursive_approval_forbidden",
            ));
        }

        // Verify canonical digest still matches the stored request verbatim.
        let (_, encoded, digest) = ticket_call_bundle(&stored_req)?;
        let digest_hex = rustic_agent::hex_encode_digest(&digest);
        if encoded != self.approvals[rec_idx].call
            || digest_hex != self.approvals[rec_idx].exact.request_digest_hex
        {
            return Err(ExecFailure::with_detail(
                RBusError::Conflict,
                "request_digest_mismatch",
            ));
        }

        // Verify every original grant is still live AND re-authorize all call requirements.
        let orig_grants = self.approvals[rec_idx].grants.clone();
        if !orig_grants
            .iter()
            .all(|&gid| self.authority.is_grant_live(gid, tick))
        {
            self.approvals[rec_idx].close();
            return Err(ExecFailure::with_detail(
                RBusError::Revoked,
                "grant_no_longer_live",
            ));
        }

        let orig_caller = CallerContext {
            subject,
            is_admin: false,
        };
        let Some(action_desc) = self
            .schema
            .find_action(&stored_req.service, &stored_req.action)
        else {
            return Err(ExecFailure::simple(RBusError::NotFound, "unknown_action"));
        };
        let required_action = action_desc.required_action;
        let (scope, base_label, raw_path) =
            crate::engine::call_requirements::resolve_scope(orig_caller, &stored_req)
                .map_err(ExecFailure::from_err)?;
        let base = crate::engine::call_requirements::CallRequirements::new(
            base_label,
            scope,
            required_action,
        );
        let reqs = self.call_requirements(orig_caller, &stored_req, &raw_path, base, tick)?;
        let mut primary_grant: Option<GrantId> = None;
        for (req_scope, req_actions) in &reqs.needed {
            let gid = self
                .authority
                .authorize(subject, req_scope, *req_actions, tick, true)
                .map_err(ExecFailure::from_err)?;
            primary_grant = primary_grant.or(Some(gid));
        }

        // Re-verify live precondition immediately before executing.
        let pre = self.approvals[rec_idx].exact.precondition.clone();
        if let Some(ref precondition) = pre
            && let Err(reason) = self.verify_precondition(precondition)
        {
            self.approvals[rec_idx].mark_precondition_failed(tick, Some(&reason));
            return Err(ExecFailure::with_detail(
                RBusError::Conflict,
                "precondition_failed",
            ));
        }

        // Mark single-shot ticket Executed and drop stored request BEFORE dispatch so
        // re-execution is impossible and side-effects (e.g. `mission.merge` closing sibling
        // mission tickets) cannot overwrite this ticket's `Executed` status.
        let is_for_mission = matches!(
            self.approvals[rec_idx].exact.status,
            ApprovalStatus::ApprovedForMission { .. }
        );
        self.approvals[rec_idx].stored_request = None;
        if !is_for_mission {
            let _ = self.approvals[rec_idx].exact.mark_executed(0, tick);
            self.approvals[rec_idx].exact.executed_audit_seq = None;
            self.approvals[rec_idx].call.clear();
        }

        // Execute the exact stored request once!
        let outcome = if stored_req.service == "mission" && stored_req.action == "merge" {
            self.exec_mission_merge_inner(orig_caller, &stored_req, tick, true)
        } else {
            self.dispatch_call_action(orig_caller, &stored_req, &raw_path, tick)
        };

        let audit_detail = format!("approved_exec_id={id}");
        match outcome {
            Ok((new_version, result_payload, canonical_resource)) => {
                let exec_audit_seq = self.record_audit(
                    tick,
                    subject,
                    primary_grant,
                    &stored_req.service,
                    &stored_req.action,
                    &canonical_resource,
                    AuditOutcome::Allowed,
                    &audit_detail,
                );
                if is_for_mission {
                    let _ = self.approvals[rec_idx]
                        .exact
                        .mark_executed(exec_audit_seq, tick);
                } else {
                    self.approvals[rec_idx].exact.executed_audit_seq = Some(exec_audit_seq);
                }
                if let Some(idem_key) = self.approvals[rec_idx].orig_idempotency_key {
                    let cached_resp = CallResponse {
                        status: Ok(()),
                        new_version,
                        payload: result_payload.clone(),
                        audit_seq: exec_audit_seq,
                    };
                    self.store_idempotency(subject, idem_key, digest, cached_resp);
                }

                let Value::Map(mut fields) =
                    encode_exact_summary(&self.approvals[rec_idx].exact, tick)
                else {
                    unreachable!();
                };
                fields.push((String::from("executed"), Value::Bool(true)));
                fields.push((String::from("result"), result_payload));
                if let Some(ver) = new_version {
                    fields.push((String::from("new_version"), Value::U64(ver)));
                }
                Ok((new_version, Value::Map(fields), format!("approval:{id}")))
            }
            Err(failure) => {
                let exec_audit_seq = self.record_audit(
                    tick,
                    subject,
                    primary_grant,
                    &stored_req.service,
                    &stored_req.action,
                    &reqs.label,
                    AuditOutcome::from_error(failure.error),
                    failure.detail,
                );
                if is_for_mission {
                    let _ = self.approvals[rec_idx]
                        .exact
                        .mark_executed(exec_audit_seq, tick);
                } else {
                    self.approvals[rec_idx].exact.executed_audit_seq = Some(exec_audit_seq);
                }
                Err(failure)
            }
        }
    }
}
