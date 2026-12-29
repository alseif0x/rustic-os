// SPDX-License-Identifier: Apache-2.0
//! Immutable RO-VMO backing objects, revocable leases, strict per-client private
//! session isolation arenas, and zero-leakage auditing (`#343`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use rustic_agent::SpaceId;
use rustic_crypto::sha256;

use super::{
    IsolationEvidenceKind, LicenseClass, PrivacyPolicy, RESOURCE_EXCHANGE_SCHEMA_V1,
    ResourceEligibilityInput, ResourceKind, SharingMode, TrustDomain,
};

/// Unique identifier for a sealed read-only VMO backing object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RoVmoId(pub u64);

/// Unique identifier for a revocable client lease.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeaseId(pub u64);

/// Unique identifier for a consumer client session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientId(pub u64);

/// Monotonic version number for an immutable resource backing object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResourceVersion(pub u32);

/// Lifecycle state of an immutable RO-VMO backing object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RoVmoLifecycle {
    /// Current active version bound to new clients.
    Active,
    /// Superseded by a newer version, but pinned until existing active leases finish.
    RetiredPinned,
    /// Zero active references remain; object memory has been released.
    Reclaimed,
}

/// Sealed, immutable read-only VMO backing object shared across eligible clients.
///
/// Backing bytes are strictly read-only after creation and verified via SHA-256.
/// Per-client mutable state is NEVER stored inside [`RoVmoObject`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoVmoObject {
    pub id: RoVmoId,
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
    /// Resident physical RAM size represented by this immutable backing object.
    pub size_bytes: u64,
    /// Unique on-disk storage footprint of this backing object.
    pub storage_bytes: u64,
    /// SHA-256 integrity digest over `read_only_pages`.
    pub sha256: [u8; 32],
    /// Sealed read-only backing payload bytes.
    read_only_pages: Vec<u8>,
    pub lifecycle: RoVmoLifecycle,
    /// Active shared lease holders referencing this RO-VMO (`active_refcount == active_leases.len()`).
    pub active_leases: BTreeSet<LeaseId>,
}

impl RoVmoObject {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_sealed(
        id: RoVmoId,
        resource_key: String,
        version: ResourceVersion,
        kind: ResourceKind,
        backend: String,
        trust_domain: TrustDomain,
        owner_space: SpaceId,
        license: LicenseClass,
        privacy_policy: PrivacyPolicy,
        immutable_verified: bool,
        shared_service_sandbox_verified: bool,
        size_bytes: u64,
        storage_bytes: u64,
        payload: Vec<u8>,
    ) -> Self {
        let digest = sha256(&payload);
        Self {
            id,
            resource_key,
            version,
            kind,
            backend,
            trust_domain,
            owner_space,
            license,
            privacy_policy,
            immutable_verified,
            shared_service_sandbox_verified,
            size_bytes,
            storage_bytes,
            sha256: digest,
            read_only_pages: payload,
            lifecycle: RoVmoLifecycle::Active,
            active_leases: BTreeSet::new(),
        }
    }

    /// Read-only slice view into the immutable backing pages.
    pub fn read_only_pages(&self) -> &[u8] {
        &self.read_only_pages
    }

    /// Verifies that the immutable backing pages still match their sealed SHA-256 digest.
    pub fn verify_integrity(&self) -> bool {
        sha256(&self.read_only_pages) == self.sha256
    }

    /// Current active reference count across live leases.
    pub fn active_refcount(&self) -> usize {
        self.active_leases.len()
    }

    pub(crate) fn eligibility_input(&self) -> ResourceEligibilityInput {
        ResourceEligibilityInput {
            resource_key: self.resource_key.clone(),
            version: self.version,
            kind: self.kind,
            backend: self.backend.clone(),
            trust_domain: self.trust_domain,
            owner_space: self.owner_space,
            license: self.license,
            privacy_policy: self.privacy_policy,
            immutable_verified: self.immutable_verified,
            shared_service_sandbox_verified: self.shared_service_sandbox_verified,
        }
    }
}

/// Lifecycle state of a single [`RoVmoLease`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LeaseState {
    Active,
    Revoked,
    Released,
    ExpiredIdle,
    ClientTerminated,
}

/// Revocable lease granting one client read-only mapping, shared-service access,
/// or isolated-instance accounting for a pinned resource version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoVmoLease {
    pub lease_id: LeaseId,
    pub client_id: ClientId,
    pub client_space: SpaceId,
    pub resource_key: String,
    pub vmo_id: RoVmoId,
    pub version: ResourceVersion,
    pub kind: ResourceKind,
    pub mode: SharingMode,
    pub isolation_evidence: IsolationEvidenceKind,
    pub broker_epoch: u64,
    pub acquired_at_tick: u64,
    pub last_used_tick: u64,
    pub state: LeaseState,
    /// Non-zero only when `mode == SharingMode::IsolatedInstance`.
    pub private_copy_bytes: u64,
}

impl RoVmoLease {
    pub const fn is_active(&self) -> bool {
        matches!(self.state, LeaseState::Active)
    }

    pub const fn holds_shared_mapping(&self) -> bool {
        matches!(
            self.mode,
            SharingMode::ReadOnlyMapping | SharingMode::SharedService
        )
    }
}

/// Strict per-client private session isolation arena (`#343`).
///
/// Prompts, token/KV caches, private buffers, credentials, generated outputs,
/// and private diagnostics live exclusively inside this per-client private arena
/// and are NEVER written to shared RO-VMO pages or cross-client caches/diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientSessionIsolation {
    pub client_id: ClientId,
    pub space_id: SpaceId,
    pub trust_domain: TrustDomain,
    prompts: Vec<String>,
    kv_cache: Vec<u8>,
    private_buffers: Vec<Vec<u8>>,
    credentials: Vec<String>,
    generated_outputs: Vec<String>,
    private_diagnostics: Vec<String>,
    base_arena_bytes: u64,
}

impl ClientSessionIsolation {
    /// Creates an isolated private arena for `client_id` within `space_id` / `trust_domain`.
    pub fn new(
        client_id: ClientId,
        space_id: SpaceId,
        trust_domain: TrustDomain,
        base_arena_bytes: u64,
    ) -> Self {
        Self {
            client_id,
            space_id,
            trust_domain,
            prompts: Vec::new(),
            kv_cache: Vec::new(),
            private_buffers: Vec::new(),
            credentials: Vec::new(),
            generated_outputs: Vec::new(),
            private_diagnostics: Vec::new(),
            base_arena_bytes,
        }
    }

    pub fn push_prompt(&mut self, prompt: String) {
        self.prompts.push(prompt);
    }

    pub fn append_kv_cache(&mut self, bytes: &[u8]) {
        self.kv_cache.extend_from_slice(bytes);
    }

    pub fn push_private_buffer(&mut self, bytes: Vec<u8>) {
        self.private_buffers.push(bytes);
    }

    pub fn push_credential(&mut self, credential: String) {
        self.credentials.push(credential);
    }

    pub fn push_generated_output(&mut self, output: String) {
        self.generated_outputs.push(output);
    }

    pub fn push_private_diagnostic(&mut self, diag: String) {
        self.private_diagnostics.push(diag);
    }

    pub fn prompts(&self) -> &[String] {
        &self.prompts
    }

    pub fn kv_cache(&self) -> &[u8] {
        &self.kv_cache
    }

    pub fn private_buffers(&self) -> &[Vec<u8>] {
        &self.private_buffers
    }

    pub fn credentials(&self) -> &[String] {
        &self.credentials
    }

    pub fn generated_outputs(&self) -> &[String] {
        &self.generated_outputs
    }

    pub fn private_diagnostics(&self) -> &[String] {
        &self.private_diagnostics
    }

    /// Exact measured private RAM footprint of this client's isolated arena.
    pub fn private_ram_bytes(&self) -> u64 {
        let prompt_bytes: u64 = self.prompts.iter().map(|s| s.len() as u64).sum();
        let kv_bytes = self.kv_cache.len() as u64;
        let buf_bytes: u64 = self.private_buffers.iter().map(|b| b.len() as u64).sum();
        let cred_bytes: u64 = self.credentials.iter().map(|s| s.len() as u64).sum();
        let out_bytes: u64 = self.generated_outputs.iter().map(|s| s.len() as u64).sum();
        let diag_bytes: u64 = self
            .private_diagnostics
            .iter()
            .map(|s| s.len() as u64)
            .sum();
        self.base_arena_bytes
            .saturating_add(prompt_bytes)
            .saturating_add(kv_bytes)
            .saturating_add(buf_bytes)
            .saturating_add(cred_bytes)
            .saturating_add(out_bytes)
            .saturating_add(diag_bytes)
    }

    /// Returns all non-empty private markers across all 5 sensitive classes
    /// (prompts, KV cache, private buffers, credentials, private diagnostics)
    /// for cross-boundary zero-leakage verification.
    pub fn sensitive_markers(&self) -> Vec<&[u8]> {
        let mut markers: Vec<&[u8]> = Vec::new();
        for p in &self.prompts {
            if !p.is_empty() {
                markers.push(p.as_bytes());
            }
        }
        if !self.kv_cache.is_empty() {
            markers.push(&self.kv_cache);
        }
        for b in &self.private_buffers {
            if !b.is_empty() {
                markers.push(b.as_slice());
            }
        }
        for c in &self.credentials {
            if !c.is_empty() {
                markers.push(c.as_bytes());
            }
        }
        for d in &self.private_diagnostics {
            if !d.is_empty() {
                markers.push(d.as_bytes());
            }
        }
        markers
    }

    /// Wipes all private buffers and clears arena state on client termination.
    pub fn wipe(&mut self) {
        self.prompts.clear();
        self.kv_cache.fill(0);
        self.kv_cache.clear();
        for buf in &mut self.private_buffers {
            buf.fill(0);
        }
        self.private_buffers.clear();
        self.credentials.clear();
        self.generated_outputs.clear();
        self.private_diagnostics.clear();
        self.base_arena_bytes = 0;
    }
}

/// Zero-leakage audit report proving zero client private markers crossed into
/// shared RO-VMO pages, broker diagnostics, or sibling client arenas.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeakAuditReport {
    pub audited_clients: usize,
    pub audited_markers: usize,
    pub shared_page_leaks: usize,
    pub cross_client_output_leaks: usize,
    pub cross_client_diagnostic_leaks: usize,
    pub cross_client_cache_leaks: usize,
    pub broker_diagnostic_leaks: usize,
    pub total_leaks: usize,
    pub clean: bool,
}

/// Per-resource-kind evaluation entry inside [`ResourceManagerView`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkloadEvaluationReport {
    pub kind: ResourceKind,
    pub active_objects: usize,
    pub retired_pinned_objects: usize,
    pub active_clients: usize,
    pub shared_ram_bytes: u64,
    pub private_ram_bytes: u64,
    pub unique_storage_bytes: u64,
    pub overhead_bytes: u64,
    pub saved_ram_bytes: u64,
    pub dominant_mode: Option<SharingMode>,
    pub isolation_evidence: Option<IsolationEvidenceKind>,
}

/// Fair system-wide accounting view exposed to the Resource Manager (`#343`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceManagerView {
    pub schema_version: &'static str,
    pub broker_epoch: u64,
    pub shared_ram_bytes: u64,
    pub private_ram_bytes: u64,
    pub unique_storage_bytes: u64,
    pub overhead_bytes: u64,
    pub saved_ram_bytes: u64,
    pub active_refcount: usize,
    pub active_lease_count: usize,
    pub retired_pinned_objects: usize,
    pub queued_requests: usize,
    pub workloads: Vec<WorkloadEvaluationReport>,
}

/// Report returned by `ResourceExchangeBroker::retire_version`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionRetirementReport {
    pub resource_key: String,
    pub retired_vmo_id: RoVmoId,
    pub retired_version: ResourceVersion,
    pub retired_active_leases: usize,
    pub retired_reclaimed_immediately: bool,
    pub new_vmo_id: RoVmoId,
    pub new_version: ResourceVersion,
}

/// Report returned by `ResourceExchangeBroker::evict_idle_leases`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvictionReport {
    pub evicted_leases: Vec<LeaseId>,
    pub reclaimed_vmo_ids: Vec<RoVmoId>,
    pub remaining_active_leases: usize,
}

/// Report returned by `ResourceExchangeBroker::terminate_client`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientTerminationReport {
    pub client_id: ClientId,
    pub dropped_leases: Vec<LeaseId>,
    pub reclaimed_vmo_ids: Vec<RoVmoId>,
    pub private_arena_wiped: bool,
}

/// Report returned by `ResourceExchangeBroker::simulate_broker_crash_and_recover`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultRecoveryReport {
    pub previous_epoch: u64,
    pub recovered_epoch: u64,
    pub dropped_queued_requests: usize,
    pub revalidated_active_leases: usize,
    pub verified_vmo_objects: usize,
    pub unaffected_clients_recovered: usize,
}

/// Final reference-count & leak cleanup verification report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CleanupAuditReport {
    pub active_refcount: usize,
    pub leaked_refs: usize,
    pub active_leases: usize,
    pub retired_objects_remaining: usize,
    pub clean: bool,
}

pub(crate) fn audit_zero_leakage_state(
    clients: &BTreeMap<ClientId, ClientSessionIsolation>,
    objects: &BTreeMap<RoVmoId, RoVmoObject>,
    broker_diagnostics: &[String],
) -> LeakAuditReport {
    let mut audited_markers = 0usize;
    let mut shared_page_leaks = 0usize;
    let mut cross_client_output_leaks = 0usize;
    let mut cross_client_diagnostic_leaks = 0usize;
    let mut cross_client_cache_leaks = 0usize;
    let mut broker_diagnostic_leaks = 0usize;

    for (owner_id, owner) in clients {
        let markers = owner.sensitive_markers();
        audited_markers += markers.len();
        for marker in markers {
            for obj in objects.values() {
                if contains_subslice(obj.read_only_pages(), marker) {
                    shared_page_leaks += 1;
                }
            }
            for diag in broker_diagnostics {
                if contains_subslice(diag.as_bytes(), marker) {
                    broker_diagnostic_leaks += 1;
                }
            }
            for (other_id, other) in clients {
                if other_id == owner_id {
                    continue;
                }
                if other
                    .generated_outputs()
                    .iter()
                    .any(|o| contains_subslice(o.as_bytes(), marker))
                {
                    cross_client_output_leaks += 1;
                }
                if other
                    .private_diagnostics()
                    .iter()
                    .any(|d| contains_subslice(d.as_bytes(), marker))
                {
                    cross_client_diagnostic_leaks += 1;
                }
                if contains_subslice(other.kv_cache(), marker)
                    || other
                        .private_buffers()
                        .iter()
                        .any(|b| contains_subslice(b, marker))
                {
                    cross_client_cache_leaks += 1;
                }
            }
        }
    }

    let total_leaks = shared_page_leaks
        + cross_client_output_leaks
        + cross_client_diagnostic_leaks
        + cross_client_cache_leaks
        + broker_diagnostic_leaks;
    LeakAuditReport {
        audited_clients: clients.len(),
        audited_markers,
        shared_page_leaks,
        cross_client_output_leaks,
        cross_client_diagnostic_leaks,
        cross_client_cache_leaks,
        broker_diagnostic_leaks,
        total_leaks,
        clean: total_leaks == 0,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_resource_manager_view(
    broker_epoch: u64,
    broker_base_overhead_bytes: u64,
    per_lease_overhead_bytes: u64,
    queued_requests: usize,
    objects: &BTreeMap<RoVmoId, RoVmoObject>,
    leases: &BTreeMap<LeaseId, RoVmoLease>,
    clients: &BTreeMap<ClientId, ClientSessionIsolation>,
) -> ResourceManagerView {
    let mut shared_ram_bytes = 0u64;
    let mut unique_storage_bytes = 0u64;
    let mut active_refcount = 0usize;
    let mut retired_pinned_objects = 0usize;
    let mut gross_isolated_equiv_ram = 0u64;

    let mut per_kind: BTreeMap<ResourceKind, WorkloadEvaluationReport> = BTreeMap::new();

    for obj in objects.values() {
        let entry = per_kind
            .entry(obj.kind)
            .or_insert_with(|| WorkloadEvaluationReport {
                kind: obj.kind,
                active_objects: 0,
                retired_pinned_objects: 0,
                active_clients: 0,
                shared_ram_bytes: 0,
                private_ram_bytes: 0,
                unique_storage_bytes: 0,
                overhead_bytes: 0,
                saved_ram_bytes: 0,
                dominant_mode: None,
                isolation_evidence: None,
            });
        match obj.lifecycle {
            RoVmoLifecycle::Active => entry.active_objects += 1,
            RoVmoLifecycle::RetiredPinned => {
                entry.retired_pinned_objects += 1;
                retired_pinned_objects += 1;
            }
            RoVmoLifecycle::Reclaimed => {}
        }
        unique_storage_bytes = unique_storage_bytes.saturating_add(obj.storage_bytes);
        entry.unique_storage_bytes = entry.unique_storage_bytes.saturating_add(obj.storage_bytes);

        let shared_holders: usize = obj
            .active_leases
            .iter()
            .filter_map(|id| leases.get(id))
            .filter(|l| l.is_active() && l.holds_shared_mapping())
            .count();
        if shared_holders > 0 {
            shared_ram_bytes = shared_ram_bytes.saturating_add(obj.size_bytes);
            entry.shared_ram_bytes = entry.shared_ram_bytes.saturating_add(obj.size_bytes);
            let isolated_equiv = obj.size_bytes.saturating_mul(shared_holders as u64);
            gross_isolated_equiv_ram = gross_isolated_equiv_ram.saturating_add(isolated_equiv);
            let lease_oh = per_lease_overhead_bytes.saturating_mul(shared_holders as u64);
            entry.overhead_bytes = entry.overhead_bytes.saturating_add(lease_oh);
            entry.saved_ram_bytes = entry.saved_ram_bytes.saturating_add(
                isolated_equiv.saturating_sub(obj.size_bytes.saturating_add(lease_oh)),
            );
        }
        active_refcount += obj.active_refcount();
    }

    let mut active_lease_count = 0usize;
    let mut isolated_copy_ram = 0u64;
    for lease in leases.values() {
        if !lease.is_active() {
            continue;
        }
        active_lease_count += 1;
        isolated_copy_ram = isolated_copy_ram.saturating_add(lease.private_copy_bytes);
        if let Some(entry) = per_kind.get_mut(&lease.kind) {
            entry.active_clients += 1;
            entry.private_ram_bytes = entry
                .private_ram_bytes
                .saturating_add(lease.private_copy_bytes);
            if entry.dominant_mode.is_none() {
                entry.dominant_mode = Some(lease.mode);
                entry.isolation_evidence = Some(lease.isolation_evidence);
            }
        }
    }

    let session_private_ram: u64 = clients
        .values()
        .map(ClientSessionIsolation::private_ram_bytes)
        .sum();
    let private_ram_bytes = session_private_ram.saturating_add(isolated_copy_ram);
    let overhead_bytes = broker_base_overhead_bytes
        .saturating_add(per_lease_overhead_bytes.saturating_mul(active_lease_count as u64));
    let saved_ram_bytes =
        gross_isolated_equiv_ram.saturating_sub(shared_ram_bytes.saturating_add(overhead_bytes));

    ResourceManagerView {
        schema_version: RESOURCE_EXCHANGE_SCHEMA_V1,
        broker_epoch,
        shared_ram_bytes,
        private_ram_bytes,
        unique_storage_bytes,
        overhead_bytes,
        saved_ram_bytes,
        active_refcount,
        active_lease_count,
        retired_pinned_objects,
        queued_requests,
        workloads: per_kind.into_values().collect(),
    }
}

pub(crate) fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}
