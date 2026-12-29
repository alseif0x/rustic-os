// SPDX-License-Identifier: Apache-2.0
//! RO-VMO Resource Exchange broker: revocable leases, bounded request queues,
//! fair resource accounting, idle eviction, active-pinned version retirement,
//! zero-leakage verification, and fault recovery (`#343`).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_agent::SpaceId;

pub use super::lease::{
    CleanupAuditReport, ClientTerminationReport, EvictionReport, FaultRecoveryReport,
    ResourceManagerView, VersionRetirementReport, WorkloadEvaluationReport,
};
use super::lease::{
    ClientId, ClientSessionIsolation, LeakAuditReport, LeaseId, LeaseState, ResourceVersion,
    RoVmoId, RoVmoLease, RoVmoLifecycle, RoVmoObject, audit_zero_leakage_state,
    compute_resource_manager_view,
};
use super::{
    EligibilityPolicy, ExchangeError, LicenseClass, PrivacyPolicy, ResourceKind, SharingMode,
    TrustDomain,
};

/// Default base private arena overhead per registered client (64 KiB).
pub const DEFAULT_CLIENT_ARENA_OVERHEAD_BYTES: u64 = 64 * 1024;
/// Default resident RAM overhead of the broker control plane itself (256 KiB).
pub const DEFAULT_BROKER_BASE_OVERHEAD_BYTES: u64 = 256 * 1024;
/// Default per-active-lease metadata overhead (4 KiB).
pub const DEFAULT_PER_LEASE_OVERHEAD_BYTES: u64 = 4 * 1024;

/// Configuration governing bounded queues, idle lease eviction, overhead accounting,
/// and sharing eligibility.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrokerConfig {
    pub max_queue_len: usize,
    pub idle_ttl_ticks: u64,
    pub broker_base_overhead_bytes: u64,
    pub per_lease_overhead_bytes: u64,
    pub eligibility_policy: EligibilityPolicy,
}

impl BrokerConfig {
    pub fn strict_default() -> Self {
        Self {
            max_queue_len: 16,
            idle_ttl_ticks: 300,
            broker_base_overhead_bytes: DEFAULT_BROKER_BASE_OVERHEAD_BYTES,
            per_lease_overhead_bytes: DEFAULT_PER_LEASE_OVERHEAD_BYTES,
            eligibility_policy: EligibilityPolicy::strict_default(),
        }
    }
}

/// Registration payload for a new immutable RO-VMO resource version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceRegistration {
    pub resource_key: String,
    pub version: ResourceVersion,
    pub kind: ResourceKind,
    pub backend: String,
    pub trust_domain: TrustDomain,
    pub owner_space: SpaceId,
    pub license: LicenseClass,
    pub privacy_policy: PrivacyPolicy,
    pub immutable_verified: bool,
    pub shared_service_sandbox_verified: bool,
    /// Resident physical RAM represented by this backing object (`>= payload.len()`).
    pub logical_ram_bytes: u64,
    /// Unique storage footprint represented by this backing object (`>= payload.len()`).
    pub storage_bytes: u64,
    /// Actual immutable bytes sealed by SHA-256 inside the RO-VMO.
    pub payload: Vec<u8>,
}

/// Client lease request queued or processed directly by [`ResourceExchangeBroker`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseRequest {
    pub client_id: ClientId,
    pub client_space: SpaceId,
    pub client_domain: TrustDomain,
    pub resource_key: String,
    pub requested_mode: SharingMode,
    pub now_tick: u64,
}

/// Pure `#![no_std]` `#![forbid(unsafe_code)]` RO-VMO Resource Exchange broker.
#[derive(Clone, Debug)]
pub struct ResourceExchangeBroker {
    config: BrokerConfig,
    broker_epoch: u64,
    objects: BTreeMap<RoVmoId, RoVmoObject>,
    active_versions: BTreeMap<String, RoVmoId>,
    retired_versions: BTreeMap<String, Vec<RoVmoId>>,
    leases: BTreeMap<LeaseId, RoVmoLease>,
    clients: BTreeMap<ClientId, ClientSessionIsolation>,
    request_queue: VecDeque<LeaseRequest>,
    /// Strictly aggregate non-sensitive control-plane diagnostics (NEVER client private data).
    broker_diagnostics: Vec<String>,
    next_vmo_id: u64,
    next_lease_id: u64,
}

impl ResourceExchangeBroker {
    pub fn new(config: BrokerConfig) -> Self {
        Self {
            config,
            broker_epoch: 1,
            objects: BTreeMap::new(),
            active_versions: BTreeMap::new(),
            retired_versions: BTreeMap::new(),
            leases: BTreeMap::new(),
            clients: BTreeMap::new(),
            request_queue: VecDeque::new(),
            broker_diagnostics: Vec::new(),
            next_vmo_id: 1,
            next_lease_id: 1,
        }
    }

    pub const fn broker_epoch(&self) -> u64 {
        self.broker_epoch
    }

    pub const fn config(&self) -> &BrokerConfig {
        &self.config
    }

    pub fn queued_request_count(&self) -> usize {
        self.request_queue.len()
    }

    pub fn broker_diagnostics(&self) -> &[String] {
        &self.broker_diagnostics
    }

    pub fn get_vmo(&self, id: RoVmoId) -> Option<&RoVmoObject> {
        self.objects.get(&id)
    }

    pub fn get_lease(&self, id: LeaseId) -> Option<&RoVmoLease> {
        self.leases.get(&id)
    }

    pub fn active_vmo_for_key(&self, resource_key: &str) -> Option<&RoVmoObject> {
        let id = self.active_versions.get(resource_key)?;
        self.objects.get(id)
    }

    /// Registers a client with its own strictly isolated private arena.
    pub fn register_client(
        &mut self,
        client_id: ClientId,
        space_id: SpaceId,
        trust_domain: TrustDomain,
    ) {
        self.clients.insert(
            client_id,
            ClientSessionIsolation::new(
                client_id,
                space_id,
                trust_domain,
                DEFAULT_CLIENT_ARENA_OVERHEAD_BYTES,
            ),
        );
    }

    pub fn client_session(
        &self,
        client_id: ClientId,
    ) -> Result<&ClientSessionIsolation, ExchangeError> {
        self.clients
            .get(&client_id)
            .ok_or(ExchangeError::ClientNotFound(client_id))
    }

    pub fn client_session_mut(
        &mut self,
        client_id: ClientId,
    ) -> Result<&mut ClientSessionIsolation, ExchangeError> {
        self.clients
            .get_mut(&client_id)
            .ok_or(ExchangeError::ClientNotFound(client_id))
    }

    /// Registers an initial immutable RO-VMO backing object.
    pub fn register_resource(
        &mut self,
        reg: ResourceRegistration,
    ) -> Result<RoVmoId, ExchangeError> {
        validate_registration(&reg)?;
        if self.active_versions.contains_key(&reg.resource_key) {
            return Err(ExchangeError::InvalidResource(format!(
                "resource `{}` already registered; use retire_version for upgrades",
                reg.resource_key
            )));
        }
        let id = self.insert_vmo(reg);
        Ok(id)
    }

    /// Enqueues a lease request subject to the broker's hard bounded queue ceiling.
    pub fn enqueue_request(&mut self, req: LeaseRequest) -> Result<usize, ExchangeError> {
        if self.request_queue.len() >= self.config.max_queue_len {
            return Err(ExchangeError::BoundedQueueFull {
                capacity: self.config.max_queue_len,
                queued: self.request_queue.len(),
            });
        }
        self.request_queue.push_back(req);
        Ok(self.request_queue.len())
    }

    /// Dequeues and processes the next queued lease request in FIFO order.
    pub fn process_next_queued(&mut self) -> Option<Result<RoVmoLease, ExchangeError>> {
        let req = self.request_queue.pop_front()?;
        Some(self.acquire_lease(req))
    }

    /// Evaluates eligibility and issues a revocable [`RoVmoLease`] bound to the
    /// currently active version of `req.resource_key`.
    pub fn acquire_lease(&mut self, req: LeaseRequest) -> Result<RoVmoLease, ExchangeError> {
        let client = self
            .clients
            .get(&req.client_id)
            .ok_or(ExchangeError::ClientNotFound(req.client_id))?;
        if client.space_id != req.client_space || client.trust_domain != req.client_domain {
            return Err(ExchangeError::IncompatibleSpaceOrTrustDomain {
                resource_key: req.resource_key,
                resource_space: client.space_id,
                client_space: req.client_space,
                reason: String::from(
                    "request identity does not match registered client space/domain",
                ),
            });
        }

        let vmo_id = *self
            .active_versions
            .get(&req.resource_key)
            .ok_or_else(|| ExchangeError::ResourceNotFound(req.resource_key.clone()))?;
        let vmo = self
            .objects
            .get(&vmo_id)
            .ok_or_else(|| ExchangeError::ResourceNotFound(req.resource_key.clone()))?;
        if !vmo.verify_integrity() {
            return Err(ExchangeError::DigestMismatch {
                resource_key: req.resource_key,
            });
        }

        let decision = self.config.eligibility_policy.evaluate(
            &vmo.eligibility_input(),
            req.client_space,
            req.client_domain,
            req.requested_mode,
        )?;

        let lease_id = LeaseId(self.next_lease_id);
        self.next_lease_id = self.next_lease_id.saturating_add(1);

        let private_copy_bytes = if decision.granted_mode == SharingMode::IsolatedInstance {
            vmo.size_bytes
        } else {
            0
        };
        let lease = RoVmoLease {
            lease_id,
            client_id: req.client_id,
            client_space: req.client_space,
            resource_key: vmo.resource_key.clone(),
            vmo_id,
            version: vmo.version,
            kind: vmo.kind,
            mode: decision.granted_mode,
            isolation_evidence: decision.isolation_evidence,
            broker_epoch: self.broker_epoch,
            acquired_at_tick: req.now_tick,
            last_used_tick: req.now_tick,
            state: LeaseState::Active,
            private_copy_bytes,
        };

        if let Some(vmo_mut) = self.objects.get_mut(&vmo_id) {
            vmo_mut.active_leases.insert(lease_id);
        }
        self.leases.insert(lease_id, lease.clone());
        self.broker_diagnostics.push(format!(
            "lease.acquire id={} client={} vmo={} v{} mode={} evidence={} tick={}",
            lease.lease_id.0,
            lease.client_id.0,
            lease.vmo_id.0,
            lease.version.0,
            lease.mode.as_str(),
            lease.isolation_evidence.as_str(),
            req.now_tick
        ));
        Ok(lease)
    }

    /// Runs a read-only consumer workload step using `lease_id`:
    /// reads ONLY immutable RO-VMO pages while storing prompts, KV cache, private
    /// buffers, credentials, generated output, and private diagnostics strictly inside
    /// the owning client's [`ClientSessionIsolation`] arena.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_isolated_client_work(
        &mut self,
        lease_id: LeaseId,
        prompt: &str,
        kv_bytes: &[u8],
        private_buf: &[u8],
        credential: &str,
        private_diag: &str,
        now_tick: u64,
    ) -> Result<String, ExchangeError> {
        let lease = self
            .leases
            .get_mut(&lease_id)
            .ok_or(ExchangeError::LeaseNotFound(lease_id))?;
        if !lease.is_active() {
            return Err(ExchangeError::LeaseInactive {
                lease_id,
                state: lease.state,
            });
        }
        if lease.broker_epoch != self.broker_epoch {
            return Err(ExchangeError::EpochStale {
                lease_id,
                lease_epoch: lease.broker_epoch,
                broker_epoch: self.broker_epoch,
            });
        }
        lease.last_used_tick = now_tick;
        let client_id = lease.client_id;
        let vmo_id = lease.vmo_id;
        let version = lease.version;
        let mode = lease.mode;

        let vmo = self
            .objects
            .get(&vmo_id)
            .ok_or_else(|| ExchangeError::ResourceNotFound(lease.resource_key.clone()))?;
        if !vmo.verify_integrity() {
            return Err(ExchangeError::DigestMismatch {
                resource_key: vmo.resource_key.clone(),
            });
        }
        let shared_len = vmo.read_only_pages().len();
        let digest_prefix =
            u32::from_le_bytes([vmo.sha256[0], vmo.sha256[1], vmo.sha256[2], vmo.sha256[3]]);

        let session = self
            .clients
            .get_mut(&client_id)
            .ok_or(ExchangeError::ClientNotFound(client_id))?;
        session.push_prompt(String::from(prompt));
        session.append_kv_cache(kv_bytes);
        session.push_private_buffer(private_buf.to_vec());
        session.push_credential(String::from(credential));
        session.push_private_diagnostic(String::from(private_diag));

        // Output lives strictly in this client's private arena; RO-VMO remains untouched.
        let output = format!(
            "client={} vmo={} v{} mode={} ro_bytes={} sha_tag={:#010x} prompt_len={}",
            client_id.0,
            vmo_id.0,
            version.0,
            mode.as_str(),
            shared_len,
            digest_prefix,
            prompt.len()
        );
        session.push_generated_output(output.clone());

        // Aggregate broker diagnostic logs ONLY non-sensitive metadata.
        self.broker_diagnostics.push(format!(
            "lease.exec id={} vmo={} v{} ro_bytes={} tick={}",
            lease_id.0, vmo_id.0, version.0, shared_len, now_tick
        ));
        Ok(output)
    }

    pub fn touch_lease(&mut self, lease_id: LeaseId, now_tick: u64) -> Result<(), ExchangeError> {
        let lease = self
            .leases
            .get_mut(&lease_id)
            .ok_or(ExchangeError::LeaseNotFound(lease_id))?;
        if !lease.is_active() {
            return Err(ExchangeError::LeaseInactive {
                lease_id,
                state: lease.state,
            });
        }
        lease.last_used_tick = now_tick;
        Ok(())
    }

    /// Cleanly releases an active lease and reclaims any retired RO-VMO whose refcount reaches 0.
    pub fn release_lease(&mut self, lease_id: LeaseId) -> Result<Vec<RoVmoId>, ExchangeError> {
        self.deactivate_lease(lease_id, LeaseState::Released)
    }

    /// Revokes a single active lease immediately without disturbing unaffected clients.
    pub fn revoke_lease(&mut self, lease_id: LeaseId) -> Result<Vec<RoVmoId>, ExchangeError> {
        self.deactivate_lease(lease_id, LeaseState::Revoked)
    }

    /// Terminates a client session, releasing all of its leases and wiping its private arena
    /// while leaving all unaffected clients running cleanly.
    pub fn terminate_client(
        &mut self,
        client_id: ClientId,
    ) -> Result<ClientTerminationReport, ExchangeError> {
        if !self.clients.contains_key(&client_id) {
            return Err(ExchangeError::ClientNotFound(client_id));
        }
        let target_leases: Vec<LeaseId> = self
            .leases
            .values()
            .filter(|l| l.client_id == client_id && l.is_active())
            .map(|l| l.lease_id)
            .collect();

        let mut reclaimed_vmo_ids = Vec::new();
        for lease_id in &target_leases {
            let reclaimed = self.deactivate_lease(*lease_id, LeaseState::ClientTerminated)?;
            reclaimed_vmo_ids.extend(reclaimed);
        }

        if let Some(mut session) = self.clients.remove(&client_id) {
            session.wipe();
        }
        self.broker_diagnostics.push(format!(
            "client.terminate id={} dropped_leases={}",
            client_id.0,
            target_leases.len()
        ));

        Ok(ClientTerminationReport {
            client_id,
            dropped_leases: target_leases,
            reclaimed_vmo_ids,
            private_arena_wiped: true,
        })
    }

    /// Retires the current active version of `new_reg.resource_key` in favor of a newer version.
    /// Existing active leases remain pinned on the retired version until they finish, while
    /// new clients immediately bind to the new active version.
    pub fn retire_version(
        &mut self,
        new_reg: ResourceRegistration,
    ) -> Result<VersionRetirementReport, ExchangeError> {
        validate_registration(&new_reg)?;
        let key = new_reg.resource_key.clone();
        let old_id = *self
            .active_versions
            .get(&key)
            .ok_or_else(|| ExchangeError::ResourceNotFound(key.clone()))?;
        let old_version = self
            .objects
            .get(&old_id)
            .ok_or_else(|| ExchangeError::ResourceNotFound(key.clone()))?
            .version;
        if new_reg.version <= old_version {
            return Err(ExchangeError::VersionNotNewer {
                resource_key: key,
                current: old_version,
                proposed: new_reg.version,
            });
        }

        let (old_active_leases, reclaimed_now) = {
            let old_obj = self
                .objects
                .get_mut(&old_id)
                .ok_or_else(|| ExchangeError::ResourceNotFound(key.clone()))?;
            let count = old_obj.active_refcount();
            if count == 0 {
                old_obj.lifecycle = RoVmoLifecycle::Reclaimed;
                (0, true)
            } else {
                old_obj.lifecycle = RoVmoLifecycle::RetiredPinned;
                (count, false)
            }
        };

        if reclaimed_now {
            self.objects.remove(&old_id);
        } else {
            self.retired_versions
                .entry(key.clone())
                .or_default()
                .push(old_id);
        }

        let new_version = new_reg.version;
        let new_vmo_id = self.insert_vmo(new_reg);
        self.broker_diagnostics.push(format!(
            "version.retire key={} old_v={} pinned_leases={} new_v={}",
            key, old_version.0, old_active_leases, new_version.0
        ));

        Ok(VersionRetirementReport {
            resource_key: key,
            retired_vmo_id: old_id,
            retired_version: old_version,
            retired_active_leases: old_active_leases,
            retired_reclaimed_immediately: reclaimed_now,
            new_vmo_id,
            new_version,
        })
    }

    /// Evicts active leases whose idle duration `now_tick - last_used_tick >= idle_ttl_ticks`.
    pub fn evict_idle_leases(&mut self, now_tick: u64) -> EvictionReport {
        let idle_ttl = self.config.idle_ttl_ticks;
        let stale: Vec<LeaseId> = self
            .leases
            .values()
            .filter(|l| l.is_active() && now_tick.saturating_sub(l.last_used_tick) >= idle_ttl)
            .map(|l| l.lease_id)
            .collect();

        let mut reclaimed_vmo_ids = Vec::new();
        for lease_id in &stale {
            if let Ok(reclaimed) = self.deactivate_lease(*lease_id, LeaseState::ExpiredIdle) {
                reclaimed_vmo_ids.extend(reclaimed);
            }
        }
        let remaining_active_leases = self.leases.values().filter(|l| l.is_active()).count();
        self.broker_diagnostics.push(format!(
            "leases.evict_idle evicted={} remaining={} tick={}",
            stale.len(),
            remaining_active_leases,
            now_tick
        ));

        EvictionReport {
            evicted_leases: stale,
            reclaimed_vmo_ids,
            remaining_active_leases,
        }
    }

    /// Simulates a broker control-plane crash and deterministic recovery:
    /// increments `broker_epoch`, clears transient queued requests, verifies all immutable
    /// RO-VMO SHA-256 digests, and rebinds active leases belonging to surviving clients.
    pub fn simulate_broker_crash_and_recover(
        &mut self,
    ) -> Result<FaultRecoveryReport, ExchangeError> {
        let previous_epoch = self.broker_epoch;
        self.broker_epoch = self.broker_epoch.saturating_add(1);
        let dropped_queued_requests = self.request_queue.len();
        self.request_queue.clear();

        for obj in self.objects.values() {
            if !obj.verify_integrity() {
                return Err(ExchangeError::DigestMismatch {
                    resource_key: obj.resource_key.clone(),
                });
            }
        }

        let mut revalidated_active_leases = 0usize;
        let mut recovered_clients = alloc::collections::BTreeSet::new();
        for lease in self.leases.values_mut() {
            if lease.is_active()
                && self.clients.contains_key(&lease.client_id)
                && self.objects.contains_key(&lease.vmo_id)
            {
                lease.broker_epoch = self.broker_epoch;
                revalidated_active_leases += 1;
                recovered_clients.insert(lease.client_id);
            }
        }

        self.broker_diagnostics.push(format!(
            "broker.recover prev_epoch={} new_epoch={} revalidated_leases={}",
            previous_epoch, self.broker_epoch, revalidated_active_leases
        ));

        Ok(FaultRecoveryReport {
            previous_epoch,
            recovered_epoch: self.broker_epoch,
            dropped_queued_requests,
            revalidated_active_leases,
            verified_vmo_objects: self.objects.len(),
            unaffected_clients_recovered: recovered_clients.len(),
        })
    }

    /// Audits every registered client's private markers against shared RO-VMO pages,
    /// broker diagnostics, and every other client's outputs, diagnostics, and caches.
    pub fn audit_zero_leakage(&self) -> LeakAuditReport {
        audit_zero_leakage_state(&self.clients, &self.objects, &self.broker_diagnostics)
    }

    /// Computes fair Resource Manager accounting across all active objects, leases,
    /// per-client private arenas, broker overhead, and independent per-kind workloads.
    pub fn resource_manager_view(&self) -> ResourceManagerView {
        compute_resource_manager_view(
            self.broker_epoch,
            self.config.broker_base_overhead_bytes,
            self.config.per_lease_overhead_bytes,
            self.request_queue.len(),
            &self.objects,
            &self.leases,
            &self.clients,
        )
    }

    /// Verifies that all RO-VMO references have been cleanly released with zero leaks.
    pub fn verify_full_cleanup(&self) -> CleanupAuditReport {
        let active_refcount: usize = self
            .objects
            .values()
            .map(RoVmoObject::active_refcount)
            .sum();
        let active_leases = self.leases.values().filter(|l| l.is_active()).count();
        let retired_objects_remaining: usize = self
            .objects
            .values()
            .filter(|o| o.lifecycle == RoVmoLifecycle::RetiredPinned)
            .count();
        let leaked_refs = active_refcount.abs_diff(active_leases) + active_refcount;
        CleanupAuditReport {
            active_refcount,
            leaked_refs,
            active_leases,
            retired_objects_remaining,
            clean: active_refcount == 0
                && active_leases == 0
                && retired_objects_remaining == 0
                && leaked_refs == 0,
        }
    }

    fn insert_vmo(&mut self, reg: ResourceRegistration) -> RoVmoId {
        let id = RoVmoId(self.next_vmo_id);
        self.next_vmo_id = self.next_vmo_id.saturating_add(1);
        let key = reg.resource_key.clone();
        let obj = RoVmoObject::new_sealed(
            id,
            reg.resource_key,
            reg.version,
            reg.kind,
            reg.backend,
            reg.trust_domain,
            reg.owner_space,
            reg.license,
            reg.privacy_policy,
            reg.immutable_verified,
            reg.shared_service_sandbox_verified,
            reg.logical_ram_bytes,
            reg.storage_bytes,
            reg.payload,
        );
        self.objects.insert(id, obj);
        self.active_versions.insert(key, id);
        id
    }

    fn deactivate_lease(
        &mut self,
        lease_id: LeaseId,
        new_state: LeaseState,
    ) -> Result<Vec<RoVmoId>, ExchangeError> {
        let lease = self
            .leases
            .get_mut(&lease_id)
            .ok_or(ExchangeError::LeaseNotFound(lease_id))?;
        if !lease.is_active() {
            return Err(ExchangeError::LeaseInactive {
                lease_id,
                state: lease.state,
            });
        }
        lease.state = new_state;
        let vmo_id = lease.vmo_id;
        let resource_key = lease.resource_key.clone();

        let mut reclaimed = Vec::new();
        let should_reclaim = if let Some(obj) = self.objects.get_mut(&vmo_id) {
            obj.active_leases.remove(&lease_id);
            obj.lifecycle == RoVmoLifecycle::RetiredPinned && obj.active_leases.is_empty()
        } else {
            false
        };

        if should_reclaim {
            if let Some(mut obj) = self.objects.remove(&vmo_id) {
                obj.lifecycle = RoVmoLifecycle::Reclaimed;
                reclaimed.push(vmo_id);
            }
            if let Some(list) = self.retired_versions.get_mut(&resource_key) {
                list.retain(|&id| id != vmo_id);
                if list.is_empty() {
                    self.retired_versions.remove(&resource_key);
                }
            }
        }
        Ok(reclaimed)
    }
}

fn validate_registration(reg: &ResourceRegistration) -> Result<(), ExchangeError> {
    if reg.resource_key.trim().is_empty() {
        return Err(ExchangeError::InvalidResource(String::from(
            "resource_key must not be empty",
        )));
    }
    if reg.backend.trim().is_empty() {
        return Err(ExchangeError::InvalidResource(String::from(
            "backend must not be empty",
        )));
    }
    if reg.payload.is_empty() {
        return Err(ExchangeError::InvalidResource(String::from(
            "RO-VMO backing payload must not be empty",
        )));
    }
    if reg.logical_ram_bytes < reg.payload.len() as u64
        || reg.storage_bytes < reg.payload.len() as u64
    {
        return Err(ExchangeError::InvalidResource(String::from(
            "logical_ram_bytes and storage_bytes must be >= payload.len()",
        )));
    }
    Ok(())
}
