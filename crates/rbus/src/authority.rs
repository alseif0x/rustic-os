// SPDX-License-Identifier: Apache-2.0
//! Full `ADR-0002` authority engine for RusticOS `RBus`.
//!
//! Enforces kernel-authenticated subject identity, explicit resource/action grants without
//! fixed `Low`/`Medium`/`Total` tiers, separation of authority from autonomy and confirmation,
//! strict canonical workspace containment, bounded monotonic lifetimes, and O(1) revocation.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

use crate::error::RBusError;

/// Kernel-authenticated process incarnation identity.
///
/// Must originate from kernel/supervisor IPC endpoint registration and never be trusted
/// from caller-supplied payload arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubjectId {
    pub boot_gen: u64,
    pub pid: u64,
}

impl SubjectId {
    /// Constructs a subject identity from a kernel boot generation and process ID.
    pub const fn new(boot_gen: u64, pid: u64) -> Self {
        Self { boot_gen, pid }
    }
}

/// Monotonic unique identifier assigned to an issued [`GrantRecord`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GrantId(pub u64);

impl GrantId {
    /// Returns the raw numeric grant identifier.
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Explicit action capability bitmask (no fixed permission tiers).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct ActionMask(u32);

impl ActionMask {
    /// Empty action set granting no operations.
    pub const NONE: Self = Self(0);
    /// Schema and service discovery (`list`/`describe`); grants no operational authority.
    pub const DISCOVER: Self = Self(1);
    /// Read resource contents or metadata.
    pub const READ: Self = Self(2);
    /// Modify existing resource state.
    pub const WRITE: Self = Self(4);
    /// Create new files, directories, or objects.
    pub const CREATE: Self = Self(8);
    /// Remove or unlink resources.
    pub const DELETE: Self = Self(16);
    /// Create CoW workspace snapshots.
    pub const SNAPSHOT: Self = Self(32);
    /// Roll back CoW workspace snapshots.
    pub const ROLLBACK: Self = Self(64);
    /// Launch or control executables and processes.
    pub const EXEC: Self = Self(128);
    /// Read append-only audit records.
    pub const AUDIT_READ: Self = Self(256);
    /// Issue/revoke grants or administer scoped resources.
    pub const ADMIN: Self = Self(512);
    /// All defined action bits (`1..=512`, value `1023`).
    pub const ALL: Self = Self(1023);

    /// Returns the raw 32-bit bitmask.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Constructs an [`ActionMask`] from raw bits, rejecting any undefined bits.
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if (bits & !Self::ALL.0) != 0 {
            None
        } else {
            Some(Self(bits))
        }
    }

    /// Returns `true` when no action bits are set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` when `self` includes every bit present in `required`.
    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    /// Returns the bitwise union of two action masks.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns the bitwise intersection of two action masks.
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Removes all bits present in `other` from `self`.
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

impl BitOr for ActionMask {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitOrAssign for ActionMask {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for ActionMask {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        self.intersection(rhs)
    }
}

impl BitAndAssign for ActionMask {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// Execution autonomy mode, strictly orthogonal to granted authority (`ADR-0002`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AutonomyMode {
    /// Human-initiated interactive operation.
    Manual = 0,
    /// Programmatic or agent-delegated execution within the same grant ceiling.
    Delegated = 1,
}

impl AutonomyMode {
    /// Returns the stable wire code for this autonomy mode.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Decodes a wire code into an [`AutonomyMode`].
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Manual),
            1 => Some(Self::Delegated),
            _ => None,
        }
    }
}

/// Human confirmation policy, strictly orthogonal to granted authority (`ADR-0002`).
///
/// Confirmation can only allow an already-authorized operation to proceed; it never grants
/// authority on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ConfirmationPolicy {
    /// No per-call confirmation required beyond live grant authorization.
    None = 0,
    /// A human must approve each matching operation; the caller cannot confirm it itself.
    Required = 1,
}

impl ConfirmationPolicy {
    /// Returns the stable wire code for this confirmation policy.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Decodes a wire code into a [`ConfirmationPolicy`].
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::None),
            1 => Some(Self::Required),
            _ => None,
        }
    }
}

/// Canonicalizes an absolute workspace path while rejecting relative paths, NUL/control
/// characters, and any `..` traversal component.
pub fn normalize_workspace_path(raw: &str) -> Result<String, RBusError> {
    if raw.is_empty() || !raw.starts_with('/') {
        return Err(RBusError::Invalid);
    }
    for ch in raw.chars() {
        if (ch as u32) <= 0x1F || ch == '\x7F' {
            return Err(RBusError::Invalid);
        }
    }

    let mut components: Vec<&str> = Vec::new();
    for segment in raw.split('/') {
        match segment {
            "" | "." => {}
            ".." => return Err(RBusError::Invalid),
            part => components.push(part),
        }
    }

    if components.is_empty() {
        return Ok(String::from("/"));
    }

    let total_len: usize = components.iter().map(|c| 1 + c.len()).sum();
    let mut out = String::with_capacity(total_len);
    for comp in components {
        out.push('/');
        out.push_str(comp);
    }
    Ok(out)
}

/// Checks whether a service identifier is valid (non-empty, no control chars or NUL).
pub fn is_valid_service_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|ch| (ch as u32) > 0x1F && ch != '\x7F' && ch != '/')
}

/// Checks strict component-boundary containment of normalized absolute paths
/// (so `/work/a` covers `/work/a` and `/work/a/x.txt`, but never `/work/ab`).
fn is_within_normalized_prefix(target: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return target.starts_with('/');
    }
    target == prefix
        || (target.starts_with(prefix) && target.as_bytes().get(prefix.len()) == Some(&b'/'))
}

/// Resource boundary targeted by a capability grant or authorization check.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ResourceScope {
    /// Canonical filesystem subtree rooted at an absolute path (e.g., `/work/a`).
    Workspace(String),
    /// Named first-party or user service boundary (e.g., `vfs`, `proc`, `audit`).
    Service(String),
    /// Specific process identifier boundary.
    Process(u64),
    /// Explicit global administrative scope (still validates target path/service syntax).
    Global,
}

impl ResourceScope {
    /// Constructs a validated, canonical [`ResourceScope::Workspace`].
    pub fn workspace(path: &str) -> Result<Self, RBusError> {
        normalize_workspace_path(path).map(Self::Workspace)
    }

    /// Constructs a validated [`ResourceScope::Service`].
    pub fn service(name: &str) -> Result<Self, RBusError> {
        if !is_valid_service_name(name) {
            return Err(RBusError::Invalid);
        }
        Ok(Self::Service(String::from(name)))
    }

    /// Returns `true` when this scope is syntactically valid (no `..`, NUL, or control chars).
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Workspace(path) => normalize_workspace_path(path).is_ok(),
            Self::Service(name) => is_valid_service_name(name),
            Self::Process(_) | Self::Global => true,
        }
    }

    /// Returns `true` when `self` (the grant's scope) completely covers `target` (the
    /// requested scope) under strict canonical component-boundary rules.
    pub fn covers(&self, target: &Self) -> bool {
        match (self, target) {
            (Self::Global, req) => req.is_valid(),
            (Self::Workspace(grant_raw), Self::Workspace(target_raw)) => {
                let Ok(grant_norm) = normalize_workspace_path(grant_raw) else {
                    return false;
                };
                let Ok(target_norm) = normalize_workspace_path(target_raw) else {
                    return false;
                };
                is_within_normalized_prefix(&target_norm, &grant_norm)
            }
            (Self::Service(grant_svc), Self::Service(target_svc)) => {
                is_valid_service_name(grant_svc)
                    && is_valid_service_name(target_svc)
                    && grant_svc == target_svc
            }
            (Self::Process(grant_pid), Self::Process(target_pid)) => grant_pid == target_pid,
            _ => false,
        }
    }
}

/// Trusted kernel/broker-owned authority grant record (`ADR-0002`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantRecord {
    pub id: GrantId,
    pub subject: SubjectId,
    pub scope: ResourceScope,
    pub actions: ActionMask,
    pub autonomy: AutonomyMode,
    pub confirmation: ConfirmationPolicy,
    pub issued_tick: u64,
    pub expires_tick: Option<u64>,
    pub generation: u64,
    pub revoked: bool,
    pub revoked_tick: Option<u64>,
    pub snapshot_name: Option<String>,
}

/// Bounded FIFO of recent revoked/expired tombstones retained for accurate
/// `RBusError::Revoked`/`Expired` diagnostics and idempotent `revoke_grant` without
/// growing memory or `GrantList` VMOs across multi-hour churn.
const MAX_PRUNED_TOMBSTONES: usize = 128;
/// Upper bound on retained generation fences for dead subjects with zero active grants.
const MAX_SUBJECT_FENCES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PruneReason {
    Revoked,
    Expired(u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PrunedGrant {
    id: GrantId,
    subject: SubjectId,
    scope: ResourceScope,
    actions: ActionMask,
    reason: PruneReason,
}

/// Central `ADR-0002` authority table enforcing scoped grants, monotonic TTL expiry,
/// confirmation policy, and bounded active-set pruning on grant/subject revocation.
#[derive(Clone, Debug)]
pub struct AuthorityTable {
    grants: BTreeMap<GrantId, GrantRecord>,
    active_list: Vec<GrantRecord>,
    pruned_tombstones: VecDeque<PrunedGrant>,
    next_grant_id: u64,
    next_generation: u64,
    revocation_epoch: u64,
    subject_min_generation: BTreeMap<SubjectId, u64>,
}

impl Default for AuthorityTable {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthorityTable {
    /// Creates an empty authority table.
    pub const fn new() -> Self {
        Self {
            grants: BTreeMap::new(),
            active_list: Vec::new(),
            pruned_tombstones: VecDeque::new(),
            next_grant_id: 1,
            next_generation: 1,
            revocation_epoch: 0,
            subject_min_generation: BTreeMap::new(),
        }
    }

    fn record_tombstone(&mut self, grant: GrantRecord, reason: PruneReason) {
        if self.pruned_tombstones.len() >= MAX_PRUNED_TOMBSTONES {
            self.pruned_tombstones.pop_front();
        }
        self.pruned_tombstones.push_back(PrunedGrant {
            id: grant.id,
            subject: grant.subject,
            scope: grant.scope,
            actions: grant.actions,
            reason,
        });
    }

    fn maybe_shrink_active_list(&mut self) {
        if self.active_list.capacity() > 256
            && self.active_list.len().saturating_mul(4) < self.active_list.capacity()
        {
            self.active_list.shrink_to_fit();
        }
    }

    fn prune_subject_fences(&mut self) {
        while self.subject_min_generation.len() > MAX_SUBJECT_FENCES {
            let oldest = self
                .subject_min_generation
                .iter()
                .filter(|&(&subj, _)| !self.grants.values().any(|g| g.subject == subj))
                .min_by_key(|&(_, &generation)| generation)
                .map(|(&subj, _)| subj);
            match oldest {
                Some(subj) => {
                    self.subject_min_generation.remove(&subj);
                }
                None => break,
            }
        }
    }

    /// Sweeps all grants whose TTL deadline has elapsed (`expires_tick <= now_tick`)
    /// from the live table so memory and `GrantList` payloads remain bounded by active
    /// grants. Returns the number of expired grants pruned.
    pub fn prune_expired(&mut self, now_tick: u64) -> usize {
        let expired_ids: Vec<GrantId> = self
            .grants
            .iter()
            .filter_map(|(&id, g)| g.expires_tick.filter(|&exp| now_tick >= exp).map(|_| id))
            .collect();
        if expired_ids.is_empty() {
            return 0;
        }
        for &id in &expired_ids {
            if let Some(grant) = self.grants.remove(&id) {
                let exp = grant.expires_tick.unwrap_or(now_tick);
                self.record_tombstone(grant, PruneReason::Expired(exp));
            }
        }
        self.active_list
            .retain(|g| g.expires_tick.is_none_or(|exp| now_tick < exp));
        self.maybe_shrink_active_list();
        expired_ids.len()
    }

    /// Issues a new scoped grant with strictly monotonic [`GrantId`] and `generation`
    /// while sweeping any already-expired grants at `issued_tick`.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_grant(
        &mut self,
        subject: SubjectId,
        scope: ResourceScope,
        actions: ActionMask,
        autonomy: AutonomyMode,
        confirmation: ConfirmationPolicy,
        issued_tick: u64,
        expires_tick: Option<u64>,
        snapshot_name: Option<String>,
    ) -> GrantId {
        self.prune_expired(issued_tick);

        let id = GrantId(self.next_grant_id);
        self.next_grant_id = self.next_grant_id.saturating_add(1);

        let generation = self.next_generation;
        self.next_generation = self.next_generation.saturating_add(1);

        let canonical_scope = match scope {
            ResourceScope::Workspace(raw) => match normalize_workspace_path(&raw) {
                Ok(norm) => ResourceScope::Workspace(norm),
                Err(_) => ResourceScope::Workspace(raw),
            },
            other => other,
        };

        let record = GrantRecord {
            id,
            subject,
            scope: canonical_scope,
            actions,
            autonomy,
            confirmation,
            issued_tick,
            expires_tick,
            generation,
            revoked: false,
            revoked_tick: None,
            snapshot_name,
        };
        self.grants.insert(id, record.clone());
        self.active_list.push(record);

        id
    }

    /// Authorizes `(subject, scope, required_actions)` at monotonic `now_tick`.
    ///
    /// A single live grant must cover the entire `scope` and the entire `required_actions`
    /// bitmask; two separate grants are never combined to manufacture permission.
    ///
    /// `confirmed` states that the enforcing broker holds a live human approval for this exact
    /// call. It must never be taken from the request being authorized.
    pub fn authorize(
        &self,
        subject: SubjectId,
        scope: &ResourceScope,
        required_actions: ActionMask,
        now_tick: u64,
        confirmed: bool,
    ) -> Result<GrantId, RBusError> {
        if required_actions.is_empty() {
            return Err(RBusError::Invalid);
        }
        if !scope.is_valid() {
            return Err(RBusError::Denied);
        }

        let min_gen = self.subject_min_generation(subject);
        let mut saw_confirmation_required = false;
        let mut latest_failure: Option<RBusError> = None;

        for grant in self.grants.values() {
            if grant.subject != subject {
                continue;
            }
            if !grant.scope.covers(scope) || !grant.actions.contains(required_actions) {
                continue;
            }

            if grant.revoked || grant.generation < min_gen {
                latest_failure = Some(RBusError::Revoked);
                continue;
            }
            if !grant.expires_tick.is_none_or(|exp| now_tick < exp) {
                latest_failure = Some(RBusError::Expired);
                continue;
            }
            if grant.confirmation == ConfirmationPolicy::Required && !confirmed {
                saw_confirmation_required = true;
                continue;
            }

            return Ok(grant.id);
        }

        if saw_confirmation_required {
            return Err(RBusError::ConfirmationRequired);
        }
        if let Some(err) = latest_failure {
            return Err(err);
        }

        let mut tombstone_failure: Option<RBusError> = None;
        for tomb in &self.pruned_tombstones {
            if tomb.subject != subject {
                continue;
            }
            if !tomb.scope.covers(scope) || !tomb.actions.contains(required_actions) {
                continue;
            }
            match tomb.reason {
                PruneReason::Revoked => {
                    tombstone_failure = Some(RBusError::Revoked);
                }
                PruneReason::Expired(exp) if now_tick >= exp => {
                    tombstone_failure = Some(RBusError::Expired);
                }
                PruneReason::Expired(_) => {}
            }
        }
        if let Some(err) = tombstone_failure {
            return Err(err);
        }
        Err(RBusError::Denied)
    }

    /// Instantly revokes and prunes a single grant from the active table.
    /// Revoked grants never revive and [`GrantId`]s are never reused.
    pub fn revoke_grant(&mut self, id: GrantId, now_tick: u64) -> Result<(), RBusError> {
        if let Some(mut grant) = self.grants.remove(&id) {
            if let Ok(pos) = self.active_list.binary_search_by_key(&id, |g| g.id) {
                self.active_list.remove(pos);
            }
            grant.revoked = true;
            grant.revoked_tick = Some(now_tick);
            self.revocation_epoch = self.revocation_epoch.saturating_add(1);
            self.record_tombstone(grant, PruneReason::Revoked);
            self.prune_expired(now_tick);
            self.maybe_shrink_active_list();
            return Ok(());
        }
        if let Some(tomb) = self.pruned_tombstones.iter_mut().find(|t| t.id == id) {
            if tomb.reason != PruneReason::Revoked {
                tomb.reason = PruneReason::Revoked;
                self.revocation_epoch = self.revocation_epoch.saturating_add(1);
            }
            self.prune_expired(now_tick);
            return Ok(());
        }
        Err(RBusError::NotFound)
    }

    /// Performs subject-wide revocation by advancing the subject's minimum valid
    /// generation fence and pruning all currently live grants for `subject`.
    ///
    /// Subsequent [`AuthorityTable::issue_grant`] calls for `subject` receive a newer
    /// monotonic [`GrantId`] and generation without reviving any previously revoked grant.
    pub fn revoke_subject(&mut self, subject: SubjectId, now_tick: u64) -> usize {
        let fence_gen = self.next_generation;
        self.subject_min_generation.insert(subject, fence_gen);
        self.revocation_epoch = self.revocation_epoch.saturating_add(1);

        let victim_ids: Vec<GrantId> = self
            .grants
            .iter()
            .filter_map(|(&id, g)| (g.subject == subject).then_some(id))
            .collect();
        let mut revoked_count = 0usize;
        for id in victim_ids {
            if let Some(mut grant) = self.grants.remove(&id) {
                if !grant.revoked {
                    grant.revoked = true;
                    grant.revoked_tick = Some(now_tick);
                    revoked_count += 1;
                }
                self.record_tombstone(grant, PruneReason::Revoked);
            }
        }
        self.active_list.retain(|g| g.subject != subject);
        self.prune_expired(now_tick);
        self.prune_subject_fences();
        self.maybe_shrink_active_list();
        revoked_count
    }

    /// Looks up a currently active grant record by [`GrantId`] in O(log N) time.
    pub fn get_grant(&self, id: GrantId) -> Option<&GrantRecord> {
        self.grants.get(&id)
    }

    /// Returns `true` when grant `id` exists in the active table, is neither grant- nor
    /// subject-revoked, and has not expired at `now_tick`.
    pub fn is_grant_live(&self, id: GrantId, now_tick: u64) -> bool {
        let Some(grant) = self.get_grant(id) else {
            return false;
        };
        let min_gen = self.subject_min_generation(grant.subject);
        !grant.revoked
            && grant.generation >= min_gen
            && grant.expires_tick.is_none_or(|exp| now_tick < exp)
    }

    /// Returns the subject's minimum valid grant generation (`0` if never subject-revoked).
    pub fn subject_min_generation(&self, subject: SubjectId) -> u64 {
        self.subject_min_generation
            .get(&subject)
            .copied()
            .unwrap_or(0)
    }

    /// Returns the number of currently tracked subject revocation fences.
    pub fn tracked_subject_fences(&self) -> usize {
        self.subject_min_generation.len()
    }

    /// Returns all currently active (non-pruned) grants ordered by [`GrantId`].
    pub fn list_grants(&self) -> &[GrantRecord] {
        &self.active_list
    }

    /// Returns the monotonic revocation epoch incremented on every revocation event.
    pub const fn revocation_epoch(&self) -> u64 {
        self.revocation_epoch
    }
}
