// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` On-Device Generative Validation Contract (`#249` WP7, `rustic-ai-router-v1`).
//!
//! Core guarantees:
//! - Preserves a low-cost on-device classifier for predictable routing even when heavy
//!   generative models are unloaded or refused due to memory constraints.
//! - Validates model provenance, SHA-256 digest, redistributable non-GPL/non-proprietary
//!   license, quantization format, and peak memory budget BEFORE loading.
//! - Explicitly rejects remote LAN endpoints (e.g. `192.168.x.x`, `10.x.x.x`, `.lan`) and
//!   cloud endpoints from qualifying as on-device inference ([`AiRouterError::RemoteLanNotOnDevice`]).
//! - Supports active generation cancellation and memory release under pressure while keeping
//!   manual OS operations unconditionally available.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use super::contract::{is_lan_host, is_loopback_host, is_valid_sha256_hex};
use super::{AI_ROUTER_SCHEMA, AiRouterError, validate_ident};

/// Redistributable license classification for local models (zero GPL/LGPL/proprietary blobs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ModelLicense {
    Apache2,
    Mit,
    Bsd3,
    PermissiveOpenWeights,
    GplForbidden,
    LgplForbidden,
    ProprietaryForbidden,
    UnknownForbidden,
}

impl ModelLicense {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Apache2 => "Apache-2.0",
            Self::Mit => "MIT",
            Self::Bsd3 => "BSD-3-Clause",
            Self::PermissiveOpenWeights => "Permissive-Open-Weights",
            Self::GplForbidden => "GPL-forbidden",
            Self::LgplForbidden => "LGPL-forbidden",
            Self::ProprietaryForbidden => "Proprietary-forbidden",
            Self::UnknownForbidden => "Unknown-forbidden",
        }
    }

    pub const fn is_allowed(self) -> bool {
        matches!(
            self,
            Self::Apache2 | Self::Mit | Self::Bsd3 | Self::PermissiveOpenWeights
        )
    }
}

/// Supported deterministic quantization formats for local models.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum QuantizationFormat {
    Q4KM,
    Q5KM,
    Q8_0,
    F16,
    Int4Awq,
    Unsupported(String),
}

impl QuantizationFormat {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Q4KM => "Q4_K_M",
            Self::Q5KM => "Q5_K_M",
            Self::Q8_0 => "Q8_0",
            Self::F16 => "F16",
            Self::Int4Awq => "INT4_AWQ",
            Self::Unsupported(s) => s.as_str(),
        }
    }

    pub const fn is_supported(&self) -> bool {
        !matches!(self, Self::Unsupported(_))
    }
}

/// Honest execution locality label preventing remote LAN endpoints from masquerading as on-device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ModelExecutionLocality {
    OnDeviceLocal,
    RemoteLanEndpoint,
    RemoteCloudEndpoint,
}

impl ModelExecutionLocality {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OnDeviceLocal => "on_device_local",
            Self::RemoteLanEndpoint => "remote_lan_endpoint",
            Self::RemoteCloudEndpoint => "remote_cloud_endpoint",
        }
    }
}

/// System memory pressure level feeding [`LocalModelGuard::handle_memory_pressure`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MemoryPressureLevel {
    Normal,
    Elevated,
    Critical,
    Emergency,
}

/// Validated manifest required BEFORE loading any on-device generative or classifier model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalModelManifest {
    pub model_id: String,
    pub provenance_uri: String,
    pub publisher: String,
    pub sha256_hex: String,
    pub license: ModelLicense,
    pub quantization: QuantizationFormat,
    pub locality: ModelExecutionLocality,
    pub endpoint_host: Option<String>,
    pub peak_memory_mib: u64,
    pub context_window: u32,
    pub is_classifier_only: bool,
}

/// Honest availability status proving manual OS workflow remains independent of generative models.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManualWorkflowStatus {
    pub manual_operations_available: bool,
    pub classifier_routing_available: bool,
    pub loaded_generative_models: usize,
    pub used_memory_mib: u64,
    pub usable_budget_mib: u64,
    pub detail: String,
}

/// Currently loaded on-device model tracked by [`LocalModelGuard`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedLocalModel {
    pub manifest: LocalModelManifest,
    pub loaded_tick: u64,
    pub pinned_classifier: bool,
}

/// Active on-device generation job eligible for cancellation and pressure-triggered eviction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveLocalGeneration {
    pub gen_id: u64,
    pub model_id: String,
    pub mission_id: Option<u64>,
    pub started_tick: u64,
    pub working_memory_mib: u64,
    pub cancelled: bool,
}

/// Report returned after [`LocalModelGuard::handle_memory_pressure`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryPressureReliefReport {
    pub level: MemoryPressureLevel,
    pub cancelled_generation_ids: Vec<u64>,
    pub unloaded_model_ids: Vec<String>,
    pub released_memory_mib: u64,
    pub classifier_preserved: bool,
    pub manual_operations_available: bool,
}

/// Structured on-device generative validation benchmark record (`rustic-ai-router-v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalGenBenchmark {
    pub schema_version: String,
    pub model_id: String,
    pub locality: ModelExecutionLocality,
    pub quantization: QuantizationFormat,
    pub prompt_tokens: u32,
    pub generated_tokens: u32,
    pub ttft_ms: u64,
    /// Fixed-point tokens/sec * 100 for deterministic `#![no_std]` reporting.
    pub tokens_per_sec_x100: u64,
    pub peak_memory_mib: u64,
    pub classifier_preserved_for_routing: bool,
    pub remote_lan_rejected: bool,
    pub manual_workflow_unaffected: bool,
    /// Honest flag distinguishing host fixtures from bare-metal physical measurements.
    pub physical_hardware_measured: bool,
}

/// Pure `#![no_std]` guard enforcing provenance, license, locality, and memory bounds for
/// on-device models while preserving low-cost classifier routing and manual OS availability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalModelGuard {
    pub available_memory_mib: u64,
    pub reserved_os_floor_mib: u64,
    pub loaded_models: BTreeMap<String, LoadedLocalModel>,
    pub active_generations: BTreeMap<u64, ActiveLocalGeneration>,
    pub classifier_model_id: Option<String>,
    pub released_memory_events: u64,
    next_gen_id: u64,
}

impl LocalModelGuard {
    /// Creates a guard with total available RAM and a protected OS/manual floor.
    pub fn new(available_memory_mib: u64, reserved_os_floor_mib: u64) -> Self {
        Self {
            available_memory_mib,
            reserved_os_floor_mib,
            loaded_models: BTreeMap::new(),
            active_generations: BTreeMap::new(),
            classifier_model_id: None,
            released_memory_events: 0,
            next_gen_id: 1,
        }
    }

    /// Usable memory budget strictly above the protected OS/manual floor.
    pub const fn usable_budget_mib(&self) -> u64 {
        self.available_memory_mib
            .saturating_sub(self.reserved_os_floor_mib)
    }

    /// Current peak memory committed across loaded models and active generations.
    pub fn used_memory_mib(&self) -> u64 {
        let model_mem: u64 = self
            .loaded_models
            .values()
            .map(|m| m.manifest.peak_memory_mib)
            .sum();
        let gen_mem: u64 = self
            .active_generations
            .values()
            .filter(|g| !g.cancelled)
            .map(|g| g.working_memory_mib)
            .sum();
        model_mem.saturating_add(gen_mem)
    }

    /// Validates provenance, license, quantization, STRICT on-device locality, and memory budget.
    pub fn validate_manifest(&self, manifest: &LocalModelManifest) -> Result<(), AiRouterError> {
        let _ = validate_ident(&manifest.model_id)?;
        if manifest.provenance_uri.trim().is_empty()
            || manifest.publisher.trim().is_empty()
            || !is_valid_sha256_hex(&manifest.sha256_hex)
        {
            return Err(AiRouterError::ModelProvenanceInvalid);
        }
        if !manifest.license.is_allowed() {
            return Err(AiRouterError::UnsupportedModelLicense);
        }
        if !manifest.quantization.is_supported() {
            return Err(AiRouterError::InvalidQuantization);
        }
        if manifest.context_window == 0 || manifest.peak_memory_mib == 0 {
            return Err(AiRouterError::InvalidField);
        }
        // Strictly reject remote LAN / cloud endpoints from qualifying as on-device inference.
        if manifest.locality != ModelExecutionLocality::OnDeviceLocal {
            return Err(AiRouterError::RemoteLanNotOnDevice);
        }
        if let Some(ref host) = manifest.endpoint_host {
            let trimmed = host.trim();
            if !trimmed.is_empty() && (!is_loopback_host(trimmed) || is_lan_host(trimmed)) {
                return Err(AiRouterError::RemoteLanNotOnDevice);
            }
        }
        let projected = self
            .used_memory_mib()
            .saturating_add(manifest.peak_memory_mib);
        if projected > self.usable_budget_mib() {
            return Err(AiRouterError::InsufficientMemoryForLocalModel);
        }
        Ok(())
    }

    /// Loads a validated on-device model; refuses insufficient memory cleanly while keeping
    /// manual OS workflows and the low-cost classifier available.
    pub fn load_model(
        &mut self,
        manifest: LocalModelManifest,
        now_tick: u64,
    ) -> Result<ManualWorkflowStatus, AiRouterError> {
        self.validate_manifest(&manifest)?;
        let is_classifier = manifest.is_classifier_only;
        let id = manifest.model_id.clone();
        self.loaded_models.insert(
            id.clone(),
            LoadedLocalModel {
                manifest,
                loaded_tick: now_tick,
                pinned_classifier: is_classifier,
            },
        );
        if is_classifier {
            self.classifier_model_id = Some(id);
        }
        Ok(self.manual_workflow_status("local_model_loaded"))
    }

    /// Starts a tracked on-device generation job, checking working memory headroom.
    pub fn start_generation(
        &mut self,
        model_id: &str,
        mission_id: Option<u64>,
        working_memory_mib: u64,
        now_tick: u64,
    ) -> Result<u64, AiRouterError> {
        if !self.loaded_models.contains_key(model_id) {
            return Err(AiRouterError::ProviderNotFound);
        }
        if self.used_memory_mib().saturating_add(working_memory_mib) > self.usable_budget_mib() {
            return Err(AiRouterError::InsufficientMemoryForLocalModel);
        }
        let gen_id = self.next_gen_id;
        self.next_gen_id = self.next_gen_id.saturating_add(1);
        self.active_generations.insert(
            gen_id,
            ActiveLocalGeneration {
                gen_id,
                model_id: String::from(model_id),
                mission_id,
                started_tick: now_tick,
                working_memory_mib,
                cancelled: false,
            },
        );
        Ok(gen_id)
    }

    /// Cancels an active local generation immediately and releases its working memory.
    pub fn cancel_generation(&mut self, gen_id: u64) -> Result<u64, AiRouterError> {
        let Some(entry) = self.active_generations.remove(&gen_id) else {
            return Err(AiRouterError::ProviderNotFound);
        };
        self.released_memory_events = self.released_memory_events.saturating_add(1);
        Ok(entry.working_memory_mib)
    }

    /// Handles OS memory pressure by cancelling generative work and unloading non-classifier
    /// models while preserving the low-cost routing classifier and manual operations.
    pub fn handle_memory_pressure(
        &mut self,
        level: MemoryPressureLevel,
    ) -> MemoryPressureReliefReport {
        let mut cancelled_generation_ids = Vec::new();
        let mut unloaded_model_ids = Vec::new();
        let mut released_memory_mib = 0u64;

        if level >= MemoryPressureLevel::Elevated {
            let ids: Vec<u64> = self.active_generations.keys().copied().collect();
            for gid in ids {
                if let Some(g) = self.active_generations.remove(&gid) {
                    released_memory_mib = released_memory_mib.saturating_add(g.working_memory_mib);
                    cancelled_generation_ids.push(gid);
                }
            }
        }

        if level >= MemoryPressureLevel::Critical {
            let evict_ids: Vec<String> = self
                .loaded_models
                .iter()
                .filter(|(_, m)| !m.pinned_classifier)
                .map(|(id, _)| id.clone())
                .collect();
            for id in evict_ids {
                if let Some(m) = self.loaded_models.remove(&id) {
                    released_memory_mib =
                        released_memory_mib.saturating_add(m.manifest.peak_memory_mib);
                    unloaded_model_ids.push(id);
                }
            }
        }

        if released_memory_mib > 0 {
            self.released_memory_events = self.released_memory_events.saturating_add(1);
        }

        MemoryPressureReliefReport {
            level,
            cancelled_generation_ids,
            unloaded_model_ids,
            released_memory_mib,
            classifier_preserved: self
                .classifier_model_id
                .as_ref()
                .is_some_and(|cid| self.loaded_models.contains_key(cid)),
            manual_operations_available: true,
        }
    }

    /// Builds a validated [`LocalGenBenchmark`]; explicitly rejects non-on-device / LAN models.
    pub fn record_benchmark(
        &self,
        manifest: &LocalModelManifest,
        prompt_tokens: u32,
        generated_tokens: u32,
        ttft_ms: u64,
        tokens_per_sec_x100: u64,
        physical_hardware_measured: bool,
    ) -> Result<LocalGenBenchmark, AiRouterError> {
        if manifest.locality != ModelExecutionLocality::OnDeviceLocal {
            return Err(AiRouterError::RemoteLanNotOnDevice);
        }
        if let Some(ref host) = manifest.endpoint_host {
            let trimmed = host.trim();
            if !trimmed.is_empty() && (!is_loopback_host(trimmed) || is_lan_host(trimmed)) {
                return Err(AiRouterError::RemoteLanNotOnDevice);
            }
        }
        if !manifest.license.is_allowed() {
            return Err(AiRouterError::UnsupportedModelLicense);
        }
        if !manifest.quantization.is_supported() {
            return Err(AiRouterError::InvalidQuantization);
        }
        Ok(LocalGenBenchmark {
            schema_version: String::from(AI_ROUTER_SCHEMA),
            model_id: manifest.model_id.clone(),
            locality: ModelExecutionLocality::OnDeviceLocal,
            quantization: manifest.quantization.clone(),
            prompt_tokens,
            generated_tokens,
            ttft_ms,
            tokens_per_sec_x100,
            peak_memory_mib: manifest.peak_memory_mib,
            classifier_preserved_for_routing: self
                .classifier_model_id
                .as_ref()
                .is_some_and(|cid| self.loaded_models.contains_key(cid)),
            remote_lan_rejected: true,
            manual_workflow_unaffected: true,
            physical_hardware_measured,
        })
    }

    /// Returns honest manual-workflow status (always available regardless of local model state).
    pub fn manual_workflow_status(&self, detail: &str) -> ManualWorkflowStatus {
        let loaded_gen = self
            .loaded_models
            .values()
            .filter(|m| !m.pinned_classifier)
            .count();
        ManualWorkflowStatus {
            manual_operations_available: true,
            classifier_routing_available: self
                .classifier_model_id
                .as_ref()
                .is_some_and(|cid| self.loaded_models.contains_key(cid)),
            loaded_generative_models: loaded_gen,
            used_memory_mib: self.used_memory_mib(),
            usable_budget_mib: self.usable_budget_mib(),
            detail: String::from(detail),
        }
    }
}
