// SPDX-License-Identifier: Apache-2.0
//! OS-Enforced [`SpaceRegistry`] core: 7 editable templates, lifecycle (`create_space`,
//! `switch_space`, `lock_space`, `suspend_space`, `resume_space`, `delete_space`),
//! fail-closed mandatory VPN egress enforcement, and disposable Guest reboot cleanup (`#267`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::AuditEntry;

use super::cleanup::{
    DisposableCleanupEntry, DisposableCleanupReport, collect_preserved_audit_records,
};
use super::state::{SpaceLifecycleState, SpaceRecord, SpaceWorkState};
use super::templates::{
    BackgroundTaskPolicy, SpaceTemplate, SpaceTemplateConfig, SpaceTemplatePatch, VpnPolicy,
    VpnState, default_template_configs,
};
use super::transfer::{CrossSpaceTransfer, TransferStatus};
use super::{
    DEFAULT_SPACE_ID, MAX_SPACES, OsBoundaryMatrix, SpaceError, SpaceId, WorkspaceOwner,
    validate_host, validate_space_name,
};

/// Result of switching the active human OS space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceSwitchReport {
    pub previous_space: SpaceId,
    pub active_space: SpaceId,
    pub previous_state: SpaceLifecycleState,
    pub fenced_work_ids: Vec<u64>,
    pub suspended_agent_sessions: Vec<u64>,
}

/// Authorized outbound network egress permit issued for a space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkEgressPermit {
    pub space_id: SpaceId,
    pub host: String,
    pub port: u16,
    pub vpn_required: bool,
    pub via_vpn_profile: Option<String>,
    pub unencrypted_fallback_used: bool,
}

/// Authoritative OS-enforced Space registry (`#267`).
#[derive(Clone, Debug)]
pub struct SpaceRegistry {
    pub(super) templates: Vec<SpaceTemplateConfig>,
    pub(super) spaces: BTreeMap<SpaceId, SpaceRecord>,
    pub(super) active_space: SpaceId,
    pub(super) next_space_id: u32,
    pub(super) next_transfer_id: u64,
    pub(super) next_work_id: u64,
    pub(super) next_item_id: u64,
    pub(super) transfers: BTreeMap<u64, CrossSpaceTransfer>,
}

impl Default for SpaceRegistry {
    fn default() -> Self {
        Self::new(0)
    }
}

impl SpaceRegistry {
    /// Creates a new registry pre-seeded with the 7 editable templates and default `Personal`
    /// space (`SpaceId(1)`).
    pub fn new(now_tick: u64) -> Self {
        let templates = default_template_configs();
        let personal_cfg = templates[0].clone();
        let mut spaces = BTreeMap::new();
        spaces.insert(
            DEFAULT_SPACE_ID,
            SpaceRecord::new(
                DEFAULT_SPACE_ID,
                String::from("Personal"),
                personal_cfg,
                SpaceLifecycleState::Active,
                now_tick,
            ),
        );
        Self {
            templates,
            spaces,
            active_space: DEFAULT_SPACE_ID,
            next_space_id: DEFAULT_SPACE_ID.raw() + 1,
            next_transfer_id: 1,
            next_work_id: 1,
            next_item_id: 1,
            transfers: BTreeMap::new(),
        }
    }

    /// Returns the authoritative [`OsBoundaryMatrix`] distinguishing OS boundaries from layout.
    pub const fn boundary_matrix(&self) -> OsBoundaryMatrix {
        OsBoundaryMatrix::canonical()
    }

    /// Returns the currently active [`SpaceId`].
    pub const fn active_space_id(&self) -> SpaceId {
        self.active_space
    }

    /// Returns all 7 editable template configurations.
    pub fn templates(&self) -> &[SpaceTemplateConfig] {
        &self.templates
    }

    /// Returns the editable configuration for `template`.
    pub fn template_config(&self, template: SpaceTemplate) -> &SpaceTemplateConfig {
        self.templates
            .iter()
            .find(|c| c.template == template)
            .expect("all 7 SpaceTemplate entries are always present")
    }

    /// Edits one of the 7 built-in templates for all subsequent spaces created from it.
    pub fn edit_template(
        &mut self,
        template: SpaceTemplate,
        patch: SpaceTemplatePatch,
    ) -> Result<&SpaceTemplateConfig, SpaceError> {
        let cfg = self
            .templates
            .iter_mut()
            .find(|c| c.template == template)
            .expect("all 7 SpaceTemplate entries are always present");
        cfg.apply_patch(patch)?;
        Ok(cfg)
    }

    /// Updates the editable configuration of an existing live space.
    pub fn update_space_config(
        &mut self,
        space_id: SpaceId,
        patch: SpaceTemplatePatch,
    ) -> Result<&SpaceRecord, SpaceError> {
        let space = self
            .spaces
            .get_mut(&space_id)
            .ok_or(SpaceError::SpaceNotFound)?;
        let prev_mandatory = space.config.vpn_policy.requires_vpn();
        space.config.apply_patch(patch)?;
        if !prev_mandatory && space.config.vpn_policy.requires_vpn() {
            // Fail closed when switching to mandatory VPN until an explicit tunnel connects.
            space.vpn_state = VpnState::Disconnected;
        }
        Ok(space)
    }

    /// Lists all instantiated spaces ordered by [`SpaceId`].
    pub fn spaces(&self) -> impl Iterator<Item = &SpaceRecord> {
        self.spaces.values()
    }

    /// Looks up a space by [`SpaceId`].
    pub fn get(&self, space_id: SpaceId) -> Option<&SpaceRecord> {
        self.spaces.get(&space_id)
    }

    /// Creates a new isolated OS space instantiated from `template` (with optional VPN override).
    pub fn create_space(
        &mut self,
        name: &str,
        template: SpaceTemplate,
        vpn_override: Option<VpnPolicy>,
        now_tick: u64,
    ) -> Result<SpaceId, SpaceError> {
        if self.spaces.len() >= MAX_SPACES {
            return Err(SpaceError::SpaceLimitReached);
        }
        let valid_name = validate_space_name(name)?;
        if self
            .spaces
            .values()
            .any(|s| s.name.eq_ignore_ascii_case(&valid_name))
        {
            return Err(SpaceError::DuplicateSpaceName);
        }
        let mut cfg = self.template_config(template).clone();
        if let Some(vpn) = vpn_override {
            vpn.validate()?;
            cfg.vpn_policy = vpn;
        }
        let raw_id = self.next_space_id.max(1);
        let id = SpaceId::new(raw_id)?;
        self.next_space_id = raw_id.saturating_add(1).max(1);
        let rec = SpaceRecord::new(
            id,
            valid_name,
            cfg,
            SpaceLifecycleState::Background,
            now_tick,
        );
        self.spaces.insert(id, rec);
        Ok(id)
    }

    /// Switches the active OS space to `target_space`, IMMEDIATELY fencing all running agent work
    /// in the previous space so zero writes or network traffic can leak into `target_space`.
    pub fn switch_space(
        &mut self,
        target_space: SpaceId,
        now_tick: u64,
    ) -> Result<SpaceSwitchReport, SpaceError> {
        let target_state = self
            .spaces
            .get(&target_space)
            .ok_or(SpaceError::SpaceNotFound)?
            .state;
        if target_state == SpaceLifecycleState::Locked {
            return Err(SpaceError::SpaceLocked);
        }
        let previous_space = self.active_space;
        if previous_space == target_space {
            let space = self
                .spaces
                .get_mut(&target_space)
                .ok_or(SpaceError::SpaceNotFound)?;
            space.state = SpaceLifecycleState::Active;
            space.last_active_tick = now_tick;
            return Ok(SpaceSwitchReport {
                previous_space,
                active_space: target_space,
                previous_state: SpaceLifecycleState::Active,
                fenced_work_ids: Vec::new(),
                suspended_agent_sessions: Vec::new(),
            });
        }

        let (fenced_work_ids, suspended_agent_sessions, previous_state) =
            if let Some(prev) = self.spaces.get_mut(&previous_space) {
                let (work_ids, sessions) = prev.fence_running_work("space_switched_fenced");
                let next_state = match prev.state {
                    SpaceLifecycleState::Locked => SpaceLifecycleState::Locked,
                    _ => match prev.config.background_tasks {
                        BackgroundTaskPolicy::SuspendOnSwitch | BackgroundTaskPolicy::DenyAll => {
                            SpaceLifecycleState::Suspended
                        }
                        BackgroundTaskPolicy::AllowScoped
                        | BackgroundTaskPolicy::ThrottleOnSwitch => SpaceLifecycleState::Background,
                    },
                };
                prev.state = next_state;
                (work_ids, sessions, next_state)
            } else {
                (Vec::new(), Vec::new(), SpaceLifecycleState::Suspended)
            };

        let next = self
            .spaces
            .get_mut(&target_space)
            .ok_or(SpaceError::SpaceNotFound)?;
        next.state = SpaceLifecycleState::Active;
        next.last_active_tick = now_tick;
        self.active_space = target_space;

        Ok(SpaceSwitchReport {
            previous_space,
            active_space: target_space,
            previous_state,
            fenced_work_ids,
            suspended_agent_sessions,
        })
    }

    /// Locks `space_id`, fencing running work, wiping clipboard, and revoking transient grants.
    pub fn lock_space(&mut self, space_id: SpaceId, now_tick: u64) -> Result<usize, SpaceError> {
        let space = self
            .spaces
            .get_mut(&space_id)
            .ok_or(SpaceError::SpaceNotFound)?;
        let (fenced, _) = space.fence_running_work("space_locked");
        let _ = space.clear_clipboard();
        let _ = space.revoke_all_grants();
        space.state = SpaceLifecycleState::Locked;
        space.last_active_tick = now_tick;
        Ok(fenced.len())
    }

    /// Unlocks a previously locked space (returning it to `Active` if current, else `Background`).
    pub fn unlock_space(&mut self, space_id: SpaceId, now_tick: u64) -> Result<(), SpaceError> {
        let is_active = self.active_space == space_id;
        let space = self
            .spaces
            .get_mut(&space_id)
            .ok_or(SpaceError::SpaceNotFound)?;
        space.state = if is_active {
            SpaceLifecycleState::Active
        } else {
            SpaceLifecycleState::Background
        };
        space.last_active_tick = now_tick;
        Ok(())
    }

    /// Suspends `space_id` and fences all active work items inside it.
    pub fn suspend_space(&mut self, space_id: SpaceId, now_tick: u64) -> Result<usize, SpaceError> {
        let space = self
            .spaces
            .get_mut(&space_id)
            .ok_or(SpaceError::SpaceNotFound)?;
        if space.state == SpaceLifecycleState::Locked {
            return Err(SpaceError::SpaceLocked);
        }
        let (fenced, _) = space.fence_running_work("space_suspended");
        space.state = SpaceLifecycleState::Suspended;
        space.last_active_tick = now_tick;
        Ok(fenced.len())
    }

    /// Resumes a suspended space (fenced work remains suspended until explicitly restarted).
    pub fn resume_space(&mut self, space_id: SpaceId, now_tick: u64) -> Result<(), SpaceError> {
        let is_active = self.active_space == space_id;
        let space = self
            .spaces
            .get_mut(&space_id)
            .ok_or(SpaceError::SpaceNotFound)?;
        if space.state == SpaceLifecycleState::Locked {
            return Err(SpaceError::SpaceLocked);
        }
        space.state = if is_active {
            SpaceLifecycleState::Active
        } else {
            SpaceLifecycleState::Background
        };
        space.last_active_tick = now_tick;
        Ok(())
    }

    /// Deletes a non-active space, deterministically wiping all of its isolated OS state.
    pub fn delete_space(
        &mut self,
        space_id: SpaceId,
        _now_tick: u64,
    ) -> Result<DisposableCleanupEntry, SpaceError> {
        if !self.spaces.contains_key(&space_id) {
            return Err(SpaceError::SpaceNotFound);
        }
        if self.spaces.len() <= 1 {
            return Err(SpaceError::CannotDeleteLastSpace);
        }
        if self.active_space == space_id {
            return Err(SpaceError::CannotDeleteActiveSpace);
        }
        let cancelled = self.cancel_transfers_for_space(space_id);
        let mut removed = self
            .spaces
            .remove(&space_id)
            .ok_or(SpaceError::SpaceNotFound)?;
        Ok(removed.purge_all(cancelled))
    }

    /// Locks all spaces, fences running work, clears clipboards, revokes grants, and cancels
    /// pending cross-space transfers on OS session lock.
    pub fn on_session_lock(&mut self) {
        for space in self.spaces.values_mut() {
            let _ = space.fence_running_work("session_locked");
            let _ = space.clear_clipboard();
            let _ = space.revoke_all_grants();
            space.state = SpaceLifecycleState::Locked;
        }
        for tx in self.transfers.values_mut() {
            if matches!(
                tx.status,
                TransferStatus::PendingApproval | TransferStatus::Approved
            ) {
                tx.status = TransferStatus::Cancelled;
                tx.wipe_payload();
            }
        }
    }

    /// Fences all running agent work items across all spaces (e.g., on `stop_all`).
    pub fn fence_all_agent_work(&mut self, reason: &str) -> usize {
        let mut count = 0;
        for space in self.spaces.values_mut() {
            let (fenced, _) = space.fence_running_work(reason);
            count += fenced.len();
        }
        count
    }

    /// Updates the live VPN tunnel state for `space_id`.
    pub fn set_vpn_state(&mut self, space_id: SpaceId, state: VpnState) -> Result<(), SpaceError> {
        let space = self
            .spaces
            .get_mut(&space_id)
            .ok_or(SpaceError::SpaceNotFound)?;
        space.vpn_state = state;
        Ok(())
    }

    /// Updates the VPN enforcement policy for `space_id` (fail-closed if switching to mandatory).
    pub fn set_vpn_policy(
        &mut self,
        space_id: SpaceId,
        policy: VpnPolicy,
    ) -> Result<(), SpaceError> {
        policy.validate()?;
        let space = self
            .spaces
            .get_mut(&space_id)
            .ok_or(SpaceError::SpaceNotFound)?;
        if policy.requires_vpn() && !space.config.vpn_policy.requires_vpn() {
            space.vpn_state = VpnState::Disconnected;
        }
        space.config.vpn_policy = policy;
        Ok(())
    }

    /// Enforces both cross-space traffic fencing AND fail-closed mandatory VPN before permitting
    /// any outbound network connection from `owner` in `target_space`.
    pub fn authorize_network_egress(
        &mut self,
        owner: WorkspaceOwner,
        target_space: SpaceId,
        host: &str,
        port: u16,
    ) -> Result<NetworkEgressPermit, SpaceError> {
        let clean_host = validate_host(host)?;
        if !self.spaces.contains_key(&target_space) {
            return Err(SpaceError::SpaceNotFound);
        }
        if owner.space_id() != target_space {
            self.record_blocked_traffic(owner, target_space);
            return Err(SpaceError::CrossSpaceTrafficBlocked);
        }
        let is_active_space = self.active_space == target_space;
        let space = self
            .spaces
            .get_mut(&target_space)
            .ok_or(SpaceError::SpaceNotFound)?;
        if space.state == SpaceLifecycleState::Locked {
            return Err(SpaceError::SpaceLocked);
        }
        if owner.is_agent() {
            let has_fenced = space
                .active_work
                .iter()
                .any(|w| w.owner == owner && w.state == SpaceWorkState::FencedSuspended);
            if has_fenced || !is_active_space || space.state == SpaceLifecycleState::Suspended {
                space.blocked_cross_space_traffic =
                    space.blocked_cross_space_traffic.saturating_add(1);
                for w in &mut space.active_work {
                    if w.owner == owner {
                        w.blocked_traffic_attempts = w.blocked_traffic_attempts.saturating_add(1);
                    }
                }
                return Err(SpaceError::CrossSpaceTrafficBlocked);
            }
        }
        match &space.config.vpn_policy {
            VpnPolicy::MandatoryFailClosed { profile_id } => {
                if space.vpn_state != VpnState::Connected {
                    space.blocked_vpn_traffic = space.blocked_vpn_traffic.saturating_add(1);
                    return Err(SpaceError::VpnRequiredTrafficBlocked);
                }
                Ok(NetworkEgressPermit {
                    space_id: target_space,
                    host: clean_host,
                    port,
                    vpn_required: true,
                    via_vpn_profile: Some(profile_id.clone()),
                    unencrypted_fallback_used: false,
                })
            }
            VpnPolicy::Optional => Ok(NetworkEgressPermit {
                space_id: target_space,
                host: clean_host,
                port,
                vpn_required: false,
                via_vpn_profile: None,
                unencrypted_fallback_used: false,
            }),
        }
    }

    /// Reconciles all disposable spaces (`Guest` & `Private`) after an abrupt kill or reboot,
    /// returning an honest [`DisposableCleanupReport`] enumerating preserved `AuditEntry v2` logs.
    pub fn reconcile_disposable_guest_after_reboot(
        &mut self,
        system_audit_entries: &[AuditEntry],
        reboot_tick: u64,
    ) -> DisposableCleanupReport {
        let disposable_ids: Vec<SpaceId> = self
            .spaces
            .values()
            .filter(|s| s.config.is_disposable)
            .map(|s| s.id)
            .collect();
        let mut cleaned_spaces = Vec::new();
        let mut purged_raw_ids = Vec::new();
        for sid in disposable_ids {
            let cancelled = self.cancel_transfers_for_space(sid);
            if let Some(mut space) = self.spaces.remove(&sid) {
                purged_raw_ids.push(sid.raw());
                cleaned_spaces.push(space.purge_all(cancelled));
            }
        }
        if !self.spaces.contains_key(&self.active_space) {
            if let Some(&first_id) = self.spaces.keys().next() {
                self.active_space = first_id;
            } else {
                let personal_cfg = self.template_config(SpaceTemplate::Personal).clone();
                self.spaces.insert(
                    DEFAULT_SPACE_ID,
                    SpaceRecord::new(
                        DEFAULT_SPACE_ID,
                        String::from("Personal"),
                        personal_cfg,
                        SpaceLifecycleState::Active,
                        reboot_tick,
                    ),
                );
                self.active_space = DEFAULT_SPACE_ID;
            }
        }
        let (mut suspended_work, mut revoked_grants) = (0, 0);
        for (&sid, space) in &mut self.spaces {
            let (fenced, _) = space.fence_running_work("reboot_suspended");
            suspended_work += fenced.len();
            revoked_grants += space.revoke_all_grants();
            let _ = space.clear_clipboard();
            space.state = if sid == self.active_space {
                SpaceLifecycleState::Active
            } else {
                SpaceLifecycleState::Background
            };
        }
        let preserved = collect_preserved_audit_records(system_audit_entries, &purged_raw_ids);
        DisposableCleanupReport::new(
            reboot_tick,
            cleaned_spaces,
            preserved,
            suspended_work,
            revoked_grants,
        )
    }

    pub(super) fn enforce_read_boundary(
        &self,
        owner: WorkspaceOwner,
        target_space: SpaceId,
    ) -> Result<(), SpaceError> {
        let space = self
            .spaces
            .get(&target_space)
            .ok_or(SpaceError::SpaceNotFound)?;
        if owner.space_id() != target_space {
            return Err(SpaceError::CrossSpaceAccessDenied);
        }
        if space.state == SpaceLifecycleState::Locked {
            return Err(SpaceError::SpaceLocked);
        }
        Ok(())
    }

    pub(super) fn enforce_write_boundary(
        &mut self,
        owner: WorkspaceOwner,
        target_space: SpaceId,
    ) -> Result<(), SpaceError> {
        if !self.spaces.contains_key(&target_space) {
            return Err(SpaceError::SpaceNotFound);
        }
        if owner.space_id() != target_space {
            if let Some(t) = self.spaces.get_mut(&target_space) {
                t.blocked_cross_space_writes = t.blocked_cross_space_writes.saturating_add(1);
            }
            if let Some(o) = self.spaces.get_mut(&owner.space_id()) {
                o.blocked_cross_space_writes = o.blocked_cross_space_writes.saturating_add(1);
                for w in &mut o.active_work {
                    if w.owner == owner {
                        w.blocked_write_attempts = w.blocked_write_attempts.saturating_add(1);
                    }
                }
            }
            return Err(SpaceError::CrossSpaceWriteBlocked);
        }
        let is_active = self.active_space == target_space;
        let space = self
            .spaces
            .get_mut(&target_space)
            .ok_or(SpaceError::SpaceNotFound)?;
        if space.state == SpaceLifecycleState::Locked {
            return Err(SpaceError::SpaceLocked);
        }
        if owner.is_agent() {
            let fenced = space
                .active_work
                .iter()
                .any(|w| w.owner == owner && w.state == SpaceWorkState::FencedSuspended);
            if fenced || !is_active || space.state == SpaceLifecycleState::Suspended {
                space.blocked_cross_space_writes =
                    space.blocked_cross_space_writes.saturating_add(1);
                for w in &mut space.active_work {
                    if w.owner == owner {
                        w.blocked_write_attempts = w.blocked_write_attempts.saturating_add(1);
                    }
                }
                return Err(SpaceError::CrossSpaceWriteBlocked);
            }
        }
        if space.state == SpaceLifecycleState::Suspended {
            return Err(SpaceError::SpaceSuspended);
        }
        Ok(())
    }

    pub(super) fn cancel_transfers_for_space(&mut self, space_id: SpaceId) -> usize {
        let mut count = 0;
        for tx in self.transfers.values_mut() {
            if (tx.source_space == space_id || tx.destination_space == space_id)
                && matches!(
                    tx.status,
                    TransferStatus::PendingApproval | TransferStatus::Approved
                )
            {
                tx.status = TransferStatus::Cancelled;
                tx.wipe_payload();
                count += 1;
            }
        }
        count
    }

    pub(super) fn alloc_item_id(&mut self) -> u64 {
        let id = self.next_item_id;
        self.next_item_id = self.next_item_id.saturating_add(1).max(1);
        id
    }

    fn record_blocked_traffic(&mut self, owner: WorkspaceOwner, target_space: SpaceId) {
        if let Some(t) = self.spaces.get_mut(&target_space) {
            t.blocked_cross_space_traffic = t.blocked_cross_space_traffic.saturating_add(1);
        }
        if let Some(o) = self.spaces.get_mut(&owner.space_id()) {
            o.blocked_cross_space_traffic = o.blocked_cross_space_traffic.saturating_add(1);
            for w in &mut o.active_work {
                if w.owner == owner {
                    w.blocked_traffic_attempts = w.blocked_traffic_attempts.saturating_add(1);
                }
            }
        }
    }
}
