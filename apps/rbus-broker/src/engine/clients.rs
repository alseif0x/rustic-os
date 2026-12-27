// SPDX-License-Identifier: Apache-2.0
//! Connected `RBus` clients as the engine sees them: who is an administrator, and what has to
//! end when a client goes away. Kernel PIDs are never reused within a boot, so state bound to
//! a departed PID is closed rather than inherited by a later process.

use super::*;
use crate::branch::{MAX_BRANCHES, MAX_OPEN_BRANCHES_PER_SUBJECT};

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
        self.admin_pids.remove(&subject.pid);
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
    }

    /// Revokes one grant and closes the tickets it had asked for: whatever is granted next
    /// starts without approvals.
    pub(crate) fn revoke_grant(&mut self, id: GrantId, tick: u64) -> Result<(), RBusError> {
        self.authority.revoke_grant(id, tick)?;
        self.close_approvals(|ticket| ticket.grants.contains(&id));
        Ok(())
    }

    /// Open branches `owner` may have at once. The limit protects the others from a client;
    /// administrators are what it protects.
    pub(crate) fn max_open_branches(&self, owner: SubjectId) -> usize {
        if self.admin_pids.contains(&owner.pid) {
            MAX_BRANCHES
        } else {
            MAX_OPEN_BRANCHES_PER_SUBJECT
        }
    }

    /// Closes the tickets, rules and workflow definitions of a departed or revoked subject and
    /// discards its branches and missions, except those with staged work left to review.
    pub(super) fn end_unfinished_work_of(&mut self, subject: SubjectId) {
        self.close_approvals(|ticket| ticket.subject == subject);
        self.workflows.forget_owner(subject);
        for name in self.branches.discard_empty_of(subject) {
            self.missions.roll_back_open(&name);
        }
    }
}
