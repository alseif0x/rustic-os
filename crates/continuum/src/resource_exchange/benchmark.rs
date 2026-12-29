// SPDX-License-Identifier: Apache-2.0
//! Deterministic 5-client shared RO-VMO vs 5-isolated-instance benchmark comparing
//! memory, storage, and latency while honestly reporting both overhead and savings (`#343`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_agent::SpaceId;

use super::broker::{BrokerConfig, LeaseRequest, ResourceExchangeBroker, ResourceRegistration};
use super::lease::{ClientId, ResourceVersion};
use super::{
    ExchangeError, IsolationEvidenceKind, LicenseClass, PrivacyPolicy, RESOURCE_EXCHANGE_SCHEMA_V1,
    ResourceKind, SharingMode, TrustDomain,
};

const BENCHMARK_CLIENT_COUNT: usize = 5;
/// Modeled broker IPC lease-bind overhead per client in microseconds (honestly accounted).
const BROKER_IPC_LEASE_OVERHEAD_US: u64 = 45;
/// Modeled cold private backing-load cost per MiB for an isolated instance in microseconds.
const COLD_COPY_US_PER_MIB: u64 = 120;
/// Modeled read/execution latency for a shared or isolated client in microseconds.
const BASE_EXEC_LATENCY_US: u64 = 350;

/// Side-by-side metrics comparing 5 shared RO-VMO clients against 5 isolated instances.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchmarkWorkloadMetrics {
    pub resource_kind: ResourceKind,
    pub resource_key: String,
    pub client_count: usize,
    pub backing_ram_bytes: u64,
    pub per_client_private_ram_bytes: u64,
    /// Total RAM in shared mode: 1x backing + N private arenas + explicit broker/lease overhead.
    pub shared_total_ram_bytes: u64,
    /// Total RAM in isolated mode: N x backing + N private arenas.
    pub isolated_total_ram_bytes: u64,
    /// Explicit broker control-plane + lease-table RAM overhead (reported honestly).
    pub overhead_bytes: u64,
    /// Net RAM saved after subtracting `overhead_bytes`.
    pub saved_ram_bytes: u64,
    /// Unique backing storage in shared RO-VMO mode (1x).
    pub shared_storage_bytes: u64,
    /// Duplicated backing storage across 5 isolated instances (5x).
    pub isolated_storage_bytes: u64,
    /// Net storage saved.
    pub saved_storage_bytes: u64,
    /// Per-client startup + inference latency in shared mode (includes `broker_ipc_overhead_us`).
    pub shared_latency_us: u64,
    /// Per-client startup + inference latency in isolated mode (includes cold backing copy).
    pub isolated_latency_us: u64,
    /// Explicit per-client broker/lease IPC latency overhead in microseconds.
    pub broker_ipc_overhead_us: u64,
    pub isolation_evidence: IsolationEvidenceKind,
}

/// Complete 5-client benchmark report evaluating an immutable asset (`Font`) and
/// `ModelWeights` separately against 5 isolated instances.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FiveClientBenchmarkReport {
    pub schema_version: &'static str,
    pub immutable_asset: BenchmarkWorkloadMetrics,
    pub model_weights: BenchmarkWorkloadMetrics,
    pub total_shared_ram_bytes: u64,
    pub total_isolated_ram_bytes: u64,
    pub total_overhead_bytes: u64,
    pub total_saved_ram_bytes: u64,
    pub total_saved_storage_bytes: u64,
    pub zero_private_leaks_verified: bool,
    pub post_cleanup_refcount: usize,
}

/// Executes 5 fixture clients against BOTH an immutable asset (`Font` atlas) and
/// opaque `ModelWeights` RO-VMO (0% AI Clean Edition safe), comparing shared RO-VMO
/// memory, latency, and storage against 5 isolated instances while honestly reporting
/// both broker/lease overhead and net savings.
pub fn benchmark_five_clients_vs_isolated() -> Result<FiveClientBenchmarkReport, ExchangeError> {
    let config = BrokerConfig::strict_default();
    let mut broker = ResourceExchangeBroker::new(config.clone());
    let space = SpaceId(7);
    let domain = TrustDomain::WorkspaceSpace(space);

    for idx in 1..=BENCHMARK_CLIENT_COUNT {
        broker.register_client(ClientId(idx as u64), space, domain);
    }

    let font_ram = 12 * 1024 * 1024;
    let font_storage = 10 * 1024 * 1024;
    let weights_ram = 64 * 1024 * 1024;
    let weights_storage = 56 * 1024 * 1024;

    broker.register_resource(ResourceRegistration {
        resource_key: String::from("asset:font:inter-regular"),
        version: ResourceVersion(1),
        kind: ResourceKind::Font,
        backend: String::from("font-atlas-ro"),
        trust_domain: TrustDomain::SystemImmutable,
        owner_space: space,
        license: LicenseClass::OpenRedistributable,
        privacy_policy: PrivacyPolicy::PublicImmutable,
        immutable_verified: true,
        shared_service_sandbox_verified: false,
        logical_ram_bytes: font_ram,
        storage_bytes: font_storage,
        payload: b"RUSTIC_RO_VMO::FONT_ATLAS::INTER_REGULAR::V1::IMMUTABLE".to_vec(),
    })?;

    broker.register_resource(ResourceRegistration {
        resource_key: String::from("weights:compact-q8-base"),
        version: ResourceVersion(1),
        kind: ResourceKind::ModelWeights,
        backend: String::from("cpu-ro-vmo"),
        trust_domain: domain,
        owner_space: space,
        license: LicenseClass::LocalSharedPermitted,
        privacy_policy: PrivacyPolicy::SpaceScopedImmutable,
        immutable_verified: true,
        shared_service_sandbox_verified: false,
        logical_ram_bytes: weights_ram,
        storage_bytes: weights_storage,
        payload: b"RUSTIC_RO_VMO::OPAQUE_WEIGHT_TENSORS::Q8_0::V1::IMMUTABLE".to_vec(),
    })?;

    let mut font_leases = Vec::new();
    let mut weight_leases = Vec::new();

    for idx in 1..=BENCHMARK_CLIENT_COUNT {
        let cid = ClientId(idx as u64);
        let f_lease = broker.acquire_lease(LeaseRequest {
            client_id: cid,
            client_space: space,
            client_domain: domain,
            resource_key: String::from("asset:font:inter-regular"),
            requested_mode: SharingMode::ReadOnlyMapping,
            now_tick: 10,
        })?;
        let w_lease = broker.acquire_lease(LeaseRequest {
            client_id: cid,
            client_space: space,
            client_domain: domain,
            resource_key: String::from("weights:compact-q8-base"),
            requested_mode: SharingMode::ReadOnlyMapping,
            now_tick: 10,
        })?;

        broker.execute_isolated_client_work(
            f_lease.lease_id,
            &format!("BENCH_FONT_PROMPT_CLIENT_{idx}"),
            format!("BENCH_FONT_KV_{idx}").as_bytes(),
            format!("BENCH_FONT_BUF_{idx}").as_bytes(),
            &format!("BENCH_FONT_CRED_{idx}"),
            &format!("BENCH_FONT_DIAG_{idx}"),
            12,
        )?;
        broker.execute_isolated_client_work(
            w_lease.lease_id,
            &format!("BENCH_WEIGHTS_PROMPT_CLIENT_{idx}"),
            format!("BENCH_WEIGHTS_KV_{idx}").as_bytes(),
            format!("BENCH_WEIGHTS_BUF_{idx}").as_bytes(),
            &format!("BENCH_WEIGHTS_CRED_{idx}"),
            &format!("BENCH_WEIGHTS_DIAG_{idx}"),
            14,
        )?;
        font_leases.push(f_lease);
        weight_leases.push(w_lease);
    }

    let leak_audit = broker.audit_zero_leakage();
    let per_client_private_ram_bytes = broker.client_session(ClientId(1))?.private_ram_bytes();
    let half_broker_base = config.broker_base_overhead_bytes / 2;

    let immutable_asset = compute_workload_metrics(
        ResourceKind::Font,
        "asset:font:inter-regular",
        font_ram,
        font_storage,
        per_client_private_ram_bytes / 2,
        half_broker_base
            .saturating_add(config.per_lease_overhead_bytes * BENCHMARK_CLIENT_COUNT as u64),
        IsolationEvidenceKind::ImmutableReadOnlyDataMapping,
    );
    let model_weights = compute_workload_metrics(
        ResourceKind::ModelWeights,
        "weights:compact-q8-base",
        weights_ram,
        weights_storage,
        per_client_private_ram_bytes - (per_client_private_ram_bytes / 2),
        (config.broker_base_overhead_bytes - half_broker_base)
            .saturating_add(config.per_lease_overhead_bytes * BENCHMARK_CLIENT_COUNT as u64),
        IsolationEvidenceKind::ImmutableReadOnlyDataMapping,
    );

    for lease in font_leases.into_iter().chain(weight_leases) {
        let _ = broker.release_lease(lease.lease_id)?;
    }
    let cleanup = broker.verify_full_cleanup();

    Ok(FiveClientBenchmarkReport {
        schema_version: RESOURCE_EXCHANGE_SCHEMA_V1,
        total_shared_ram_bytes: immutable_asset
            .shared_total_ram_bytes
            .saturating_add(model_weights.shared_total_ram_bytes),
        total_isolated_ram_bytes: immutable_asset
            .isolated_total_ram_bytes
            .saturating_add(model_weights.isolated_total_ram_bytes),
        total_overhead_bytes: immutable_asset
            .overhead_bytes
            .saturating_add(model_weights.overhead_bytes),
        total_saved_ram_bytes: immutable_asset
            .saved_ram_bytes
            .saturating_add(model_weights.saved_ram_bytes),
        total_saved_storage_bytes: immutable_asset
            .saved_storage_bytes
            .saturating_add(model_weights.saved_storage_bytes),
        zero_private_leaks_verified: leak_audit.clean,
        post_cleanup_refcount: cleanup.active_refcount,
        immutable_asset,
        model_weights,
    })
}

fn compute_workload_metrics(
    resource_kind: ResourceKind,
    resource_key: &str,
    backing_ram_bytes: u64,
    backing_storage_bytes: u64,
    per_client_private_ram_bytes: u64,
    overhead_bytes: u64,
    isolation_evidence: IsolationEvidenceKind,
) -> BenchmarkWorkloadMetrics {
    let n = BENCHMARK_CLIENT_COUNT as u64;
    let total_private = per_client_private_ram_bytes.saturating_mul(n);
    let shared_total_ram_bytes = backing_ram_bytes
        .saturating_add(total_private)
        .saturating_add(overhead_bytes);
    let isolated_total_ram_bytes = backing_ram_bytes
        .saturating_mul(n)
        .saturating_add(total_private);
    let saved_ram_bytes = isolated_total_ram_bytes.saturating_sub(shared_total_ram_bytes);

    let shared_storage_bytes = backing_storage_bytes;
    let isolated_storage_bytes = backing_storage_bytes.saturating_mul(n);
    let saved_storage_bytes = isolated_storage_bytes.saturating_sub(shared_storage_bytes);

    let backing_mib = (backing_ram_bytes / (1024 * 1024)).max(1);
    let shared_latency_us = BASE_EXEC_LATENCY_US.saturating_add(BROKER_IPC_LEASE_OVERHEAD_US);
    let isolated_latency_us =
        BASE_EXEC_LATENCY_US.saturating_add(backing_mib.saturating_mul(COLD_COPY_US_PER_MIB));

    BenchmarkWorkloadMetrics {
        resource_kind,
        resource_key: String::from(resource_key),
        client_count: BENCHMARK_CLIENT_COUNT,
        backing_ram_bytes,
        per_client_private_ram_bytes,
        shared_total_ram_bytes,
        isolated_total_ram_bytes,
        overhead_bytes,
        saved_ram_bytes,
        shared_storage_bytes,
        isolated_storage_bytes,
        saved_storage_bytes,
        shared_latency_us,
        isolated_latency_us,
        broker_ipc_overhead_us: BROKER_IPC_LEASE_OVERHEAD_US,
        isolation_evidence,
    }
}
