// SPDX-License-Identifier: Apache-2.0
//! Connected `RBus` clients as the engine sees them: who is an administrator, and what has to
//! end when a client goes away. Kernel PIDs are never reused within a boot, so state bound to
//! a departed PID is closed rather than inherited by a later process.

use super::*;
use crate::mission::{MAX_OPEN_MISSIONS, MAX_OPEN_MISSIONS_PER_SUBJECT, MissionState};

impl<F: BrokerFs> BrokerEngine<F> {
    /// Records a `RegisterClient` attempt in the structured audit log.
    pub fn record_client_registration(
        &mut self,
        caller: CallerContext,
        target_pid: u64,
        target_is_admin: bool,
        allowed: bool,
        tick: u64,
    ) -> u64 {
        let resource = format!("pid:{target_pid}");
        if allowed && target_is_admin {
            self.note_admin_client(target_pid);
        }
        let (outcome, detail) = if allowed {
            (
                AuditOutcome::Allowed,
                if target_is_admin {
                    "registered_admin"
                } else {
                    "registered_client"
                },
            )
        } else {
            (AuditOutcome::Denied, "admin_required")
        };
        self.record_audit(
            tick,
            caller.subject,
            None,
            "broker",
            "register_client",
            &resource,
            outcome,
            detail,
        )
    }

    /// Marks `pid` as a connected administrator client.
    pub fn note_admin_client(&mut self, pid: u64) {
        self.admin_pids.insert(pid);
    }

    /// Handles one closed connection of `subject`. `remaining` are the subjects of the
    /// connections still open; only the last one of `subject` ends what is bound to it.
    pub fn connection_closed(
        &mut self,
        subject: SubjectId,
        mut remaining: impl Iterator<Item = SubjectId>,
    ) {
        if !remaining.any(|other| other == subject) {
            self.client_disconnected(subject);
        }
    }

    /// Ends everything bound to `subject` once its last `RBus` connection is gone.
    pub fn client_disconnected(&mut self, subject: SubjectId) {
        let tick = self.last_tick;
        self.admin_pids.remove(&subject.pid);
        self.end_agent_session_on_disconnect(subject, tick);
        let _ = self.runs.request_kill_for_owner(subject, tick);
        self.end_unfinished_work_of(subject);
        self.js.client_gone(subject.pid);
        self.pty.client_gone(subject.pid);
        if self
            .sys
            .pending_open
            .as_ref()
            .is_some_and(|open| open.owner == subject)
        {
            self.sys.pending_open = None;
        }
        self.net_stream_owners.retain(|_, owner| *owner != subject);
        let _ = self.unregister_dynamic_owner(subject, tick);
        self.app_firewall.clear_pid(subject.pid);
        let _ = self.authority.revoke_subject(subject, tick);
        if subject.pid != 0
            && let Some(ui) = self.ui.as_deref_mut()
        {
            let _ = ui.close_windows_for_pid(subject.pid);
        }
    }

    /// Revokes one grant and closes the tickets it had asked for: whatever is granted next
    /// starts without approvals.
    pub(crate) fn revoke_grant(&mut self, id: GrantId, tick: u64) -> Result<(), RBusError> {
        self.authority.revoke_grant(id, tick)?;
        self.close_approvals(|ticket| ticket.grants.contains(&id));
        Ok(())
    }

    /// Open persistent missions `owner` may hold at once.
    pub(crate) fn max_open_missions(&self, owner: SubjectId) -> usize {
        if self.admin_pids.contains(&owner.pid) {
            MAX_OPEN_MISSIONS
        } else {
            MAX_OPEN_MISSIONS_PER_SUBJECT
        }
    }

    /// Closes the tickets, rules and workflow definitions of a departed or revoked subject and
    /// discards its empty open missions, preserving any mission with staged changes for review.
    pub(super) fn end_unfinished_work_of(&mut self, subject: SubjectId) {
        self.clear_pending_pairing_for(subject);
        self.close_approvals(|ticket| ticket.subject() == subject);
        self.workflows.forget_owner(subject);
        let candidates: Vec<(u64, u64)> = self
            .missions
            .all()
            .iter()
            .filter(|m| m.owner() == subject && matches!(m.state, MissionState::Open))
            .map(|m| (m.id, m.branch_id))
            .collect();
        for (mid, bid) in candidates {
            let is_empty = self
                .fs
                .branch_changes(bid)
                .is_ok_and(|changes| changes.is_empty());
            if is_empty {
                let _ = self.fs.branch_drop(bid);
                if let Some(m) = self.missions.get_mut(mid) {
                    let _ = m.discard(m.updated_tick);
                }
                let _ = self.persist_mission_record(mid);
            }
        }
    }
}
