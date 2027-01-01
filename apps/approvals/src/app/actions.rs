// SPDX-License-Identifier: Apache-2.0
//! Privileged administrative actions over `RBus` for the Aurora Forge **Agents** app
//! (`/bin/approvals.elf`).
//!
//! Every mutating decision invoked here is gated upstream by `InputOrigin::Hardware`
//! verification in `mod.rs` so non-admin synthetic clicks are strictly rejected.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, RBusError, Value};

use super::GuardBus;
use super::model::{ApprovalItem, AuditVerifyStatus, format_stop_stage};
use super::state::GuardState;
use super::trusted::PendingTrustedKind;

/// Status message emitted whenever an approval attempt is blocked by a truncated payload (`P2 #4`).
pub(super) const STATUS_APPROVAL_TRUNCATED: &str =
    "Load full approval content before approving (payload truncated)";

impl GuardState {
    // --- Agent Session Controls ---

    pub(super) fn pause_or_resume_session(&mut self, session_id: u64, bus: &mut impl GuardBus) {
        let Some(sess) = self.sessions.iter().find(|s| s.id == session_id).cloned() else {
            self.status_line = format!("Session #{session_id} not found");
            return;
        };
        if matches!(sess.state.as_str(), "stopping" | "stopped" | "expired") {
            self.status_line = format!("Session #{} is already {}", sess.id, sess.state);
            return;
        }

        // If already paused locally, resume any suspended mission for this session.
        if self.is_session_paused(session_id) || sess.state == "paused" {
            let suspended_mid = self
                .missions
                .iter()
                .find(|m| {
                    m.state == "suspended"
                        && (m.session_id == Some(session_id)
                            || (sess.subject_pid > 0 && m.subject_pid == sess.subject_pid))
                })
                .map(|m| m.id);
            self.paused_sessions.retain(|&id| id != session_id);
            if let Some(mid) = suspended_mid {
                self.resume_mission(mid, bus);
                self.status_line =
                    format!("Resumed session {} (mission #{mid} reopened)", sess.name);
            } else {
                self.decisions += 1;
                self.refresh(bus);
                self.status_line = format!("Resumed session {}", sess.name);
            }
            return;
        }

        // Collect active mission IDs associated with this session to suspend cleanly.
        let mut target_missions = alloc::vec::Vec::new();
        if let Some(mid) = sess.active_mission_id {
            target_missions.push(mid);
        }
        for m in &self.missions {
            let owned = m.session_id == Some(session_id)
                || (sess.subject_pid > 0 && m.subject_pid == sess.subject_pid);
            if owned
                && (m.state == "open" || m.state == "submitted")
                && !target_missions.contains(&m.id)
            {
                target_missions.push(m.id);
            }
        }

        let mut suspended_count = 0usize;
        for mid in target_missions {
            let req = CallRequest {
                service: String::from("mission"),
                action: String::from("suspend"),
                resource: String::from("service:mission"),
                args: vec![
                    (String::from("mission_id"), Value::U64(mid)),
                    (
                        String::from("comment"),
                        Value::Str(String::from("paused_by_operator")),
                    ),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            if let Ok(resp) = bus.call(&req)
                && resp.status.is_ok()
            {
                suspended_count += 1;
            }
        }

        if suspended_count == 0 && sess.subject_pid > 0 {
            let revoke_req = CallRequest {
                service: String::from("audit"),
                action: String::from("revoke_pid"),
                resource: String::from("audit"),
                args: vec![(String::from("pid"), Value::U64(sess.subject_pid))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let _ = bus.call(&revoke_req);
        }

        if !self.paused_sessions.contains(&session_id) {
            self.paused_sessions.push(session_id);
        }
        self.decisions += 1;
        self.refresh(bus);
        self.status_line = if suspended_count > 0 {
            format!(
                "Paused session {} ({suspended_count} mission suspended)",
                sess.name
            )
        } else {
            format!("Paused session {} (ephemeral grants fenced)", sess.name)
        };
    }

    pub(super) fn stop_session(&mut self, session_id: u64, bus: &mut impl GuardBus) {
        let name = self
            .sessions
            .iter()
            .find(|s| s.id == session_id)
            .map(|s| s.name.clone())
            .unwrap_or_else(|| format!("#{session_id}"));
        let req = CallRequest {
            service: String::from("agent"),
            action: String::from("session_stop"),
            resource: String::from("service:agent"),
            args: vec![
                (String::from("session_id"), Value::U64(session_id)),
                (
                    String::from("reason"),
                    Value::Str(String::from("stopped_by_operator")),
                ),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let raw_stage = resp
                    .payload
                    .get("stage")
                    .and_then(Value::as_str)
                    .unwrap_or("revoking_access");
                let stage_label = format_stop_stage(raw_stage);
                let new_state = resp
                    .payload
                    .get("state")
                    .and_then(Value::as_str)
                    .unwrap_or("stopping");
                let pending_runs: alloc::vec::Vec<u64> = resp
                    .payload
                    .get("pending_run_ids")
                    .and_then(Value::as_list)
                    .map(|l| l.iter().filter_map(Value::as_u64).collect())
                    .unwrap_or_default();
                let revoked = resp
                    .payload
                    .get("revoked_grants")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let suspended = resp
                    .payload
                    .get("suspended_missions")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);

                self.paused_sessions.retain(|&id| id != session_id);
                self.decisions += 1;
                self.refresh(bus);
                // Ensure the latest staged stop telemetry from the stop call is preserved
                // even if a mock `session_list` does not echo `stop`.
                if let Some(sess) = self.sessions.iter_mut().find(|s| s.id == session_id) {
                    if sess.stop_stage.is_none() {
                        sess.stop_stage = Some(String::from(raw_stage));
                    }
                    if sess.state == "active" {
                        sess.state = String::from(new_state);
                    }
                    if sess.stop_pending_runs.is_empty() && !pending_runs.is_empty() {
                        sess.stop_pending_runs = pending_runs.clone();
                    }
                }
                self.status_line = if pending_runs.is_empty() {
                    format!(
                        "Session {name} stop stage: {stage_label} ({revoked} grants revoked, {suspended} missions suspended)"
                    )
                } else {
                    format!(
                        "Session {name} stop stage: {stage_label} ({} run(s) terminating)",
                        pending_runs.len()
                    )
                };
            }
            _ => {
                self.status_line = format!("Failed to stop session {name}");
            }
        }
    }

    // --- Mission Actions ---

    pub(super) fn submit_mission(&mut self, mission_id: u64, bus: &mut impl GuardBus) {
        let title = self
            .missions
            .iter()
            .find(|m| m.id == mission_id)
            .map(|m| m.title.clone())
            .unwrap_or_else(|| format!("#{mission_id}"));
        let req = CallRequest {
            service: String::from("mission"),
            action: String::from("submit"),
            resource: String::from("service:mission"),
            args: vec![(String::from("mission_id"), Value::U64(mission_id))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                self.decisions += 1;
                self.active_diff = None;
                self.refresh(bus);
                let _ = self.load_mission_diff(mission_id, bus);
                self.status_line = format!("Submitted mission {title} for review");
            }
            _ => {
                self.status_line = format!("Failed to submit mission {title} for review");
            }
        }
    }

    /// Initiates a compositor Trusted System Prompt for `Approve & Merge`, strictly requiring
    /// a `Submitted` mission whose currently displayed diff carries a matching non-empty
    /// `review_digest` (`P1 #4`, `P1 #8`).
    pub(super) fn merge_mission(&mut self, mission_id: u64, bus: &mut impl GuardBus) {
        let Some(mission) = self.missions.iter().find(|m| m.id == mission_id).cloned() else {
            self.status_line = format!("Mission #{mission_id} not found");
            return;
        };
        if mission.state != "submitted" {
            self.status_line = format!(
                "Mission {} must be Submitted before merge (click Submit for Review first)",
                mission.title
            );
            return;
        }
        let Some(diff) = self
            .active_diff
            .as_ref()
            .filter(|d| d.mission_id == mission_id)
            .cloned()
        else {
            self.status_line = format!(
                "Load the diff for mission {} before merging (click Refresh)",
                mission.title
            );
            return;
        };
        if diff.state != "submitted" || diff.review_digest.is_empty() {
            self.status_line = format!(
                "Displayed diff for mission {} lacks a sealed review_digest — click Refresh",
                mission.title
            );
            return;
        }
        if !mission.review_digest.is_empty() && diff.review_digest != mission.review_digest {
            self.active_diff = None;
            self.status_line = format!(
                "Displayed diff for mission {} is stale — click Refresh before merge",
                mission.title
            );
            return;
        }

        let spec = self.build_merge_trusted_spec(&mission, &diff);
        self.begin_trusted_prompt(
            spec,
            PendingTrustedKind::MergeMission {
                mission_id,
                title: mission.title,
                expected_review_digest: diff.review_digest,
            },
            bus,
        );
    }

    /// Executes `mission.merge` strictly AFTER the compositor Trusted System Prompt returns
    /// hardware confirmation, passing the exact `expected_review_digest` displayed on screen.
    pub(super) fn execute_merge_mission(
        &mut self,
        mission_id: u64,
        title: &str,
        expected_review_digest: &str,
        bus: &mut impl GuardBus,
    ) {
        if expected_review_digest.is_empty() {
            self.status_line = format!("Merge aborted: missing review_digest for {title}");
            return;
        }
        let diff_still_matches = self.active_diff.as_ref().is_some_and(|d| {
            d.mission_id == mission_id
                && d.state == "submitted"
                && d.review_digest == expected_review_digest
        });
        if !diff_still_matches {
            self.status_line = format!("Merge aborted: displayed diff changed for {title}");
            return;
        }
        let args = vec![
            (String::from("mission_id"), Value::U64(mission_id)),
            (
                String::from("expected_review_digest"),
                Value::Str(String::from(expected_review_digest)),
            ),
            (
                String::from("expected_digest"),
                Value::Str(String::from(expected_review_digest)),
            ),
        ];
        let req = CallRequest {
            service: String::from("mission"),
            action: String::from("merge"),
            resource: String::from("service:mission"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let applied = resp
                    .payload
                    .get("applied")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let revoked = resp
                    .payload
                    .get("revoked_grants")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                self.decisions += 1;
                self.request_changes_open = false;
                if let Some(ref mut d) = self.active_diff
                    && d.mission_id == mission_id
                {
                    d.state = String::from("merged");
                }
                self.refresh(bus);
                self.diff_summary = format!(
                    "Merged mission {title} (mission/{mission_id}, {applied} files, {revoked} grants revoked)"
                );
                self.status_line = format!("Merged mission {title} ({applied} files)");
            }
            Ok(resp) if resp.status == Err(RBusError::Conflict) => {
                self.diff_summary = format!("Merge blocked: mission {title} has live conflict");
                self.status_line = format!("Conflict on mission {title} — click Refresh");
            }
            _ => {
                self.status_line = format!("Failed to merge mission {title}");
            }
        }
    }

    pub(super) fn request_changes_mission(
        &mut self,
        mission_id: u64,
        comment: &str,
        bus: &mut impl GuardBus,
    ) {
        let title = self
            .missions
            .iter()
            .find(|m| m.id == mission_id)
            .map(|m| m.title.clone())
            .unwrap_or_else(|| format!("#{mission_id}"));
        let note = comment.trim();
        let final_note = if note.is_empty() {
            "Changes requested by reviewer"
        } else {
            note
        };
        let req = CallRequest {
            service: String::from("mission"),
            action: String::from("request_changes"),
            resource: String::from("service:mission"),
            args: vec![
                (String::from("mission_id"), Value::U64(mission_id)),
                (
                    String::from("comment"),
                    Value::Str(String::from(final_note)),
                ),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                self.decisions += 1;
                self.request_changes_open = false;
                self.feedback_focused = false;
                self.set_feedback_note("");
                self.sync_feedback_focus();
                self.refresh(bus);
                let _ = self.load_mission_diff(mission_id, bus);
                self.status_line = format!("Requested changes on {title}: {final_note}");
            }
            _ => {
                self.status_line = format!("Failed to request changes on mission {title}");
            }
        }
    }

    pub(super) fn refresh_mission_branch(&mut self, mission_id: u64, bus: &mut impl GuardBus) {
        let title = self
            .missions
            .iter()
            .find(|m| m.id == mission_id)
            .map(|m| m.title.clone())
            .unwrap_or_else(|| format!("#{mission_id}"));
        let req = CallRequest {
            service: String::from("mission"),
            action: String::from("refresh"),
            resource: String::from("service:mission"),
            args: vec![(String::from("mission_id"), Value::U64(mission_id))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                self.decisions += 1;
                self.refresh(bus);
                let _ = self.load_mission_diff(mission_id, bus);
                self.status_line = format!("Refreshed mission {title} onto live tree");
            }
            Ok(resp) if resp.status == Err(RBusError::Conflict) => {
                self.status_line = format!("Refresh conflict on mission {title}");
            }
            _ => {
                self.status_line = format!("Failed to refresh mission {title}");
            }
        }
    }

    pub(super) fn undo_mission(&mut self, mission_id: u64, bus: &mut impl GuardBus) {
        let title = self
            .missions
            .iter()
            .find(|m| m.id == mission_id)
            .map(|m| m.title.clone())
            .unwrap_or_else(|| format!("#{mission_id}"));
        let req = CallRequest {
            service: String::from("mission"),
            action: String::from("undo"),
            resource: String::from("service:mission"),
            args: vec![(String::from("mission_id"), Value::U64(mission_id))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                self.decisions += 1;
                if let Some(ref mut d) = self.active_diff
                    && d.mission_id == mission_id
                {
                    d.state = String::from("undone");
                }
                self.refresh(bus);
                self.diff_summary = format!("Undone merged mission {title} (mission/{mission_id})");
                self.status_line = format!("Undone mission {title}");
            }
            Ok(resp) if resp.status == Err(RBusError::Conflict) => {
                self.status_line = format!("Undo conflict on mission {title}");
            }
            _ => {
                self.status_line = format!("Failed to undo mission {title}");
            }
        }
    }

    pub(super) fn abandon_mission(&mut self, mission_id: u64, bus: &mut impl GuardBus) {
        let title = self
            .missions
            .iter()
            .find(|m| m.id == mission_id)
            .map(|m| m.title.clone())
            .unwrap_or_else(|| format!("#{mission_id}"));
        let req = CallRequest {
            service: String::from("mission"),
            action: String::from("abandon"),
            resource: String::from("service:mission"),
            args: vec![(String::from("mission_id"), Value::U64(mission_id))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = match bus.call(&req) {
            Ok(r) if r.status.is_ok() => Ok(r),
            Err(RBusError::NotFound) => bus.call(&CallRequest {
                service: String::from("mission"),
                action: String::from("discard"),
                resource: String::from("service:mission"),
                args: vec![(String::from("mission_id"), Value::U64(mission_id))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            }),
            other => other,
        };
        match resp {
            Ok(r) if r.status.is_ok() => {
                self.decisions += 1;
                self.request_changes_open = false;
                if let Some(ref mut d) = self.active_diff
                    && d.mission_id == mission_id
                {
                    d.state = String::from("discarded");
                }
                self.refresh(bus);
                self.diff_summary = format!("Abandoned mission {title} (live /work untouched)");
                self.status_line = format!("Abandoned mission {title}");
            }
            _ => {
                self.status_line = format!("Failed to abandon mission {title}");
            }
        }
    }

    pub(super) fn resume_mission(&mut self, mission_id: u64, bus: &mut impl GuardBus) {
        let title = self
            .missions
            .iter()
            .find(|m| m.id == mission_id)
            .map(|m| m.title.clone())
            .unwrap_or_else(|| format!("#{mission_id}"));
        let req = CallRequest {
            service: String::from("mission"),
            action: String::from("resume"),
            resource: String::from("service:mission"),
            args: vec![(String::from("mission_id"), Value::U64(mission_id))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                self.decisions += 1;
                self.refresh(bus);
                let _ = self.load_mission_diff(mission_id, bus);
                self.status_line = format!("Resumed mission {title}");
            }
            _ => {
                self.status_line = format!("Failed to resume mission {title}");
            }
        }
    }

    // --- Isolated Run Actions ---

    pub(super) fn cancel_run(&mut self, run_id: u64, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("run"),
            action: String::from("cancel"),
            resource: String::from("service:run"),
            args: vec![(String::from("run_id"), Value::U64(run_id))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let st = resp
                    .payload
                    .get("state")
                    .and_then(Value::as_str)
                    .unwrap_or("cancelled");
                self.decisions += 1;
                self.refresh_runs(bus);
                if self.selected_run_id == Some(run_id) {
                    let _ = self.load_run_output(run_id, bus);
                }
                self.status_line = format!("Cancelled run #{run_id} (state={st})");
            }
            _ => {
                self.status_line = format!("Failed to cancel run #{run_id}");
            }
        }
    }

    // --- Exact-Content Approval Actions ---

    /// Hard safety gate (`P2 #4`): ensures `approval.show` has been loaded for `id` AND
    /// strictly refuses to open the Trusted System Prompt while `ticket.truncated` is true.
    fn ensure_approval_ready_to_approve(
        &mut self,
        id: u64,
        bus: &mut impl GuardBus,
    ) -> Option<ApprovalItem> {
        let already_loaded = self
            .selected_approval_detail
            .as_ref()
            .is_some_and(|t| t.id == id && t.detail_loaded);
        if !already_loaded {
            if self.selected_approval_id != Some(id) {
                self.approval_content_scroll = 0;
            }
            self.selected_approval_id = Some(id);
            if !self.load_approval_detail(id, bus) {
                if self.items.iter().any(|t| t.id == id) {
                    self.status_line = format!(
                        "Failed to load approval details for ticket #{id}; approval blocked"
                    );
                } else {
                    self.status_line = format!("Approval ticket #{id} not found");
                }
                return None;
            }
        }
        let Some(ticket) = self
            .selected_approval_detail
            .as_ref()
            .filter(|t| t.id == id && t.detail_loaded)
            .cloned()
        else {
            self.status_line = format!("Approval ticket #{id} not found");
            return None;
        };
        if ticket.truncated {
            self.status_line = if ticket.reached_inspection_cap() {
                format!(
                    "{STATUS_APPROVAL_TRUNCATED} — exceeds 256 KiB cap ({} B total)",
                    ticket.content_bytes
                )
            } else {
                String::from(STATUS_APPROVAL_TRUNCATED)
            };
            return None;
        }
        Some(ticket)
    }

    pub(super) fn approve_once(&mut self, id: u64, bus: &mut impl GuardBus) {
        let Some(ticket) = self.ensure_approval_ready_to_approve(id, bus) else {
            return;
        };
        let short_code = if ticket.short_code.is_empty() {
            self.short_code_for_ticket(id)
        } else {
            ticket.short_code.clone()
        };
        let spec = self.build_approval_trusted_spec(&ticket, None);
        self.begin_trusted_prompt(
            spec,
            PendingTrustedKind::ApproveOnce {
                ticket_id: id,
                short_code,
            },
            bus,
        );
    }

    pub(super) fn execute_approved_once(&mut self, id: u64, code: &str, bus: &mut impl GuardBus) {
        let mut args = vec![
            (String::from("id"), Value::U64(id)),
            (String::from("mode"), Value::Str(String::from("once"))),
        ];
        if !code.is_empty() {
            args.push((String::from("code"), Value::Str(String::from(code))));
        }
        let req = CallRequest {
            service: String::from("approval"),
            action: String::from("approve"),
            resource: String::from("service:approval"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                self.decisions += 1;
                self.approval_offset = 0;
                self.selected_approval_id = None;
                self.selected_approval_detail = None;
                self.approval_content_scroll = 0;
                self.refresh(bus);
                self.status_line = format!("Ticket #{id} approved (once)");
            }
            _ => {
                self.status_line = format!("Failed to approve ticket #{id}");
            }
        }
    }

    pub(super) fn approve_for_mission(&mut self, id: u64, bus: &mut impl GuardBus) {
        let Some(ticket) = self.ensure_approval_ready_to_approve(id, bus) else {
            return;
        };
        if ticket.disallows_for_mission() {
            self.status_line =
                String::from("Live file writes require single-use Approve Once (exact content)");
            return;
        }
        let Some(mid) = self.resolve_mission_for_approval(&ticket) else {
            self.status_line = format!("No active mission available for ticket #{id}");
            return;
        };
        let short_code = if ticket.short_code.is_empty() {
            self.short_code_for_ticket(id)
        } else {
            ticket.short_code.clone()
        };
        let spec = self.build_approval_trusted_spec(&ticket, Some(mid));
        self.begin_trusted_prompt(
            spec,
            PendingTrustedKind::ApproveForMission {
                ticket_id: id,
                mission_id: mid,
                short_code,
            },
            bus,
        );
    }

    pub(super) fn execute_approved_for_mission(
        &mut self,
        id: u64,
        mid: u64,
        code: &str,
        bus: &mut impl GuardBus,
    ) {
        let mut args = vec![
            (String::from("id"), Value::U64(id)),
            (
                String::from("mode"),
                Value::Str(String::from("for_mission")),
            ),
            (String::from("mission_id"), Value::U64(mid)),
        ];
        if !code.is_empty() {
            args.push((String::from("code"), Value::Str(String::from(code))));
        }
        let req = CallRequest {
            service: String::from("approval"),
            action: String::from("approve"),
            resource: String::from("service:approval"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                self.decisions += 1;
                self.approval_offset = 0;
                self.selected_approval_id = None;
                self.selected_approval_detail = None;
                self.approval_content_scroll = 0;
                self.refresh(bus);
                self.status_line = format!("Ticket #{id} approved for mission #{mid}");
            }
            _ => {
                self.status_line = format!("Failed to approve ticket #{id} for mission #{mid}");
            }
        }
    }

    pub(super) fn deny_approval(&mut self, id: u64, bus: &mut impl GuardBus) {
        let code = self.short_code_for_ticket(id);
        let mut args = vec![(String::from("id"), Value::U64(id))];
        if !code.is_empty() {
            args.push((String::from("code"), Value::Str(code)));
        }
        let req = CallRequest {
            service: String::from("approval"),
            action: String::from("deny"),
            resource: String::from("service:approval"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                self.decisions += 1;
                self.approval_offset = 0;
                self.selected_approval_id = None;
                self.selected_approval_detail = None;
                self.refresh(bus);
                self.status_line = format!("Ticket #{id} denied");
            }
            _ => {
                self.status_line = format!("Failed to deny ticket #{id}");
            }
        }
    }

    fn short_code_for_ticket(&self, id: u64) -> String {
        if let Some(ref d) = self.selected_approval_detail
            && d.id == id
            && !d.short_code.is_empty()
        {
            return d.short_code.clone();
        }
        self.items
            .iter()
            .find(|i| i.id == id)
            .map(|i| i.short_code.clone())
            .unwrap_or_default()
    }

    // --- Policy, Grants, Egress Firewall, Snapshots, Audit Verify ---

    pub(super) fn reload_agent_policy(&mut self, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("agent"),
            action: String::from("policy_reload"),
            resource: String::from("service:agent"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                self.decisions += 1;
                self.refresh_policy(bus);
                self.status_line = format!(
                    "Reloaded /etc/agents/policy ({}, {} rules)",
                    self.policy_status.status, self.policy_status.rule_count
                );
            }
            _ => {
                self.refresh_policy(bus);
                self.status_line = String::from("Policy reload failed (fail-closed)");
            }
        }
    }

    pub(super) fn revoke_pid(&mut self, pid: u64, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("audit"),
            action: String::from("revoke_pid"),
            resource: String::from("audit"),
            args: vec![(String::from("pid"), Value::U64(pid))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let revoked = resp
                    .payload
                    .get("revoked_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                self.decisions += 1;
                self.refresh(bus);
                self.status_line = format!("Revoked {revoked} grants for PID {pid}");
            }
            _ => {
                self.status_line = format!("Failed to revoke PID {pid}");
            }
        }
    }

    pub(super) fn set_app_firewall_policy(
        &mut self,
        target: &str,
        policy: &str,
        bus: &mut impl GuardBus,
    ) {
        let req = CallRequest {
            service: String::from("net"),
            action: String::from("set_app_policy"),
            resource: String::from("service:net"),
            args: vec![
                (String::from("target"), Value::Str(String::from(target))),
                (String::from("policy"), Value::Str(String::from(policy))),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                self.decisions += 1;
                self.refresh(bus);
                self.status_line = format!("Firewall: {target} -> {policy}");
            }
            _ => {
                self.status_line = format!("Failed to update firewall for {target}");
            }
        }
    }

    pub(super) fn inspect_snap_diff(&mut self, snap: &str, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("snap"),
            action: String::from("diff"),
            resource: String::from("/work"),
            args: vec![(String::from("from"), Value::Str(String::from(snap)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let mut parts = alloc::vec::Vec::new();
                if let Some(entries) = resp.payload.get("entries").and_then(Value::as_list) {
                    for entry in entries.iter().take(4) {
                        let kind = entry.get("kind").and_then(Value::as_str).unwrap_or("chg");
                        let path = entry.get("path").and_then(Value::as_str).unwrap_or("?");
                        parts.push(format!("{kind} {path}"));
                    }
                }
                if parts.is_empty() {
                    self.diff_summary = format!("diff {snap}: clean (no changes)");
                } else {
                    self.diff_summary = format!("diff {snap}: {}", parts.join(", "));
                }
                self.status_line = format!("Inspected diff against {snap}");
            }
            _ => {
                self.diff_summary = format!("diff {snap}: failed");
            }
        }
    }

    pub(super) fn rollback_snapshot(&mut self, snap: &str, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("snap"),
            action: String::from("rollback"),
            resource: String::from("/work"),
            args: vec![(String::from("name"), Value::Str(String::from(snap)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                self.decisions += 1;
                self.refresh_snapshots(bus);
                self.refresh_audit_and_grants(bus);
                self.diff_summary = format!("Rolled back workspace to {snap}");
                self.status_line = format!("Rolled back to {snap}");
            }
            _ => {
                self.status_line = format!("Failed to rollback {snap}");
            }
        }
    }

    pub(super) fn verify_audit_chain(&mut self, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("audit"),
            action: String::from("verify"),
            resource: String::from("audit"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let ok = resp
                    .payload
                    .get("ok")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let entries_checked = resp
                    .payload
                    .get("entries_checked")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let tip_seq = resp
                    .payload
                    .get("tip_seq")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let tip_hash = String::from(
                    resp.payload
                        .get("tip_hash")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                );
                let rollback_events = resp
                    .payload
                    .get("rollback_events")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let tampered_seq = resp.payload.get("tampered_seq").and_then(Value::as_u64);
                let error = String::from(
                    resp.payload
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                );
                if ok && rollback_events == 0 {
                    self.audit_verify = AuditVerifyStatus::Verified {
                        entries_checked,
                        tip_seq,
                        tip_hash,
                    };
                    self.status_line = format!(
                        "Chain Verified: {entries_checked} entries intact (tip #{tip_seq})"
                    );
                } else {
                    let detail = if !error.is_empty() {
                        error
                    } else if rollback_events > 0 {
                        format!("{rollback_events} rollback event(s) recorded")
                    } else {
                        String::from("chain integrity check failed")
                    };
                    self.audit_verify = AuditVerifyStatus::Tampered {
                        entries_checked,
                        rollback_events,
                        tampered_seq,
                        error: detail.clone(),
                    };
                    self.status_line = format!("Tamper / Rollback Detected: {detail}");
                }
            }
            _ => {
                self.audit_verify = AuditVerifyStatus::Tampered {
                    entries_checked: 0,
                    rollback_events: 0,
                    tampered_seq: None,
                    error: String::from("audit.verify unavailable"),
                };
                self.status_line = String::from("Audit chain verification failed");
            }
        }
    }

    // --- Trust Center Controls (hardware-origin gated in mod.rs) ---

    pub(super) fn trigger_stop_all_agents(&mut self, bus: &mut impl GuardBus) {
        let req = super::trust_center::trust_call(
            "agent",
            "stop_all",
            "service:agent",
            vec![("reason", Value::Str(String::from("trust_center_stop_all")))],
        );
        if let Ok(r) = bus.call(&req)
            && r.status.is_ok()
        {
            let s = r
                .payload
                .get("stopped_sessions")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let g = r
                .payload
                .get("revoked_grants")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let e = r
                .payload
                .get("outstanding_external_effects")
                .and_then(Value::as_list)
                .map_or(0, <[Value]>::len);
            self.decisions += 1;
            self.paused_sessions.clear();
            self.trust_center.last_stop_all_summary =
                format!("StopAll: {s} sess, {g} grants, {e} unconfirmed");
            self.refresh(bus);
            self.status_line = format!(
                "Stopped all agents ({s} sessions, {g} grants revoked, {e} need reconciliation)"
            );
        } else {
            self.status_line = String::from("Failed to execute agent.stop_all");
        }
    }

    pub(super) fn trigger_toggle_net_isolation_15m(&mut self, bus: &mut impl GuardBus) {
        let restoring = self.trust_center.net_isolated;
        let req = if restoring {
            super::trust_center::trust_call("net", "isolate_restore", "service:net", Vec::new())
        } else {
            super::trust_center::trust_call(
                "net",
                "isolate",
                "service:net",
                vec![
                    ("scope", Value::Str(String::from("all"))),
                    (
                        "ttl_ms",
                        Value::U64(super::trust_center::TRUST_ISOLATION_TTL_MS),
                    ),
                    (
                        "reason",
                        Value::Str(String::from("trust_center_15m_isolation")),
                    ),
                ],
            )
        };
        if let Ok(r) = bus.call(&req)
            && r.status.is_ok()
        {
            self.decisions += 1;
            self.trust_center.net_isolated = !restoring;
            self.trust_center.net_scope = if restoring {
                String::new()
            } else {
                String::from("all")
            };
            self.trust_center.net_remaining_ticks = if restoring {
                0
            } else {
                r.payload
                    .get("remaining_ticks")
                    .and_then(Value::as_u64)
                    .unwrap_or(90_000)
            };
            self.refresh_trust_center(bus);
            self.status_line = String::from(if restoring {
                "Restored local network connectivity"
            } else {
                "Network isolated (all, 15m) — local restore ready"
            });
        } else {
            self.status_line = String::from("Failed to update network isolation");
        }
    }

    pub(super) fn trigger_toggle_private_mode(&mut self, bus: &mut impl GuardBus) {
        let next = !self.trust_center.private_mode;
        let req = super::trust_center::trust_call(
            "sys",
            "private_mode",
            "service:sys",
            vec![("enabled", Value::Bool(next))],
        );
        if let Ok(r) = bus.call(&req)
            && r.status.is_ok()
        {
            self.decisions += 1;
            self.trust_center.private_mode = r
                .payload
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(next);
            self.trust_center.retain_required_audit = true;
            self.refresh_trust_center(bus);
            self.status_line = String::from(if self.trust_center.private_mode {
                "Private Mode ON (optional indexing/deltas off; audit retained)"
            } else {
                "Private Mode OFF (audit retained)"
            });
        } else {
            self.status_line = String::from("Failed to toggle Private Mode");
        }
    }
}
