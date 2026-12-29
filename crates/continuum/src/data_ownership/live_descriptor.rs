// SPDX-License-Identifier: Apache-2.0
//! Inert typed descriptor, revision policy, status, and metrics structures for `#293` Live
//! Components (`rustic-live-components-v1`).

use alloc::string::{String, ToString};

use super::{
    DEFAULT_SUBSCRIPTION_QUEUE_LIMIT, DataOwnershipError, FieldScope, LIVE_COMPONENTS_SCHEMA_V1,
    RecordType, SchemaVersion, SpaceId, validate_identifier, validate_space_id,
};

/// Authoritative identity of the user-owned record backing a Live Component.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ComponentSourceIdentity {
    pub service_id: String,
    pub space_id: SpaceId,
    pub record_type: RecordType,
    pub record_id: String,
}

/// Distinct reference lifecycle modes required by `ADR-0011` and `#293`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ComponentRevisionPolicy {
    /// Subscribes to live ordered updates from the owning service.
    LiveReference,
    /// Frozen to an immutable revision and SHA-256 digest; ignores newer live updates.
    PinnedReference {
        pinned_revision: u64,
        pinned_digest: String,
    },
    /// Detached static snapshot outside bus authority; cannot be remotely recalled on revocation.
    ExportedCopy {
        exported_at_revision: u64,
        exported_digest: String,
        non_recallable_notice: String,
    },
}

/// Declarative native renderer requirements. Executable components are forbidden in v1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RendererRequirements {
    pub renderer_kind: String,
    pub min_api_version: SchemaVersion,
    pub inert_declarative_only: bool,
    pub executable_code_allowed: bool,
}

impl RendererRequirements {
    /// Constructs a valid v1 inert native renderer requirement.
    pub fn inert_native(renderer_kind: impl Into<String>, min_api_version: SchemaVersion) -> Self {
        Self {
            renderer_kind: renderer_kind.into(),
            min_api_version,
            inert_declarative_only: true,
            executable_code_allowed: false,
        }
    }
}

/// Mandatory accessible fallback representation for screen readers and keyboard navigation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessibleFallback {
    pub role: String,
    pub label: String,
    pub summary_text: String,
    pub keyboard_navigable: bool,
}

/// Explicit edit capabilities routed strictly through the owning record service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditCapabilities {
    pub can_edit: bool,
    pub allowed_fields: FieldScope,
    pub requires_owning_service_commit: bool,
}

impl EditCapabilities {
    pub fn read_only() -> Self {
        Self {
            can_edit: false,
            allowed_fields: FieldScope::AllFields,
            requires_owning_service_commit: true,
        }
    }

    pub fn editable(allowed_fields: FieldScope) -> Self {
        Self {
            can_edit: true,
            allowed_fields,
            requires_owning_service_commit: true,
        }
    }
}

/// Inert typed Live Component descriptor (`rustic-live-components-v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComponentDescriptor {
    pub bus_schema: String,
    pub component_id: String,
    pub source_identity: ComponentSourceIdentity,
    pub schema: String,
    pub revision_policy: ComponentRevisionPolicy,
    pub renderer_requirements: RendererRequirements,
    pub accessible_fallback: AccessibleFallback,
    pub edit_capabilities: EditCapabilities,
}

impl ComponentDescriptor {
    /// Validates inertness, source identity, accessibility fallback, and field scopes fail-closed.
    pub fn validate(&self) -> Result<(), DataOwnershipError> {
        if self.bus_schema != LIVE_COMPONENTS_SCHEMA_V1 {
            return Err(DataOwnershipError::MalformedEncoding(
                "live_component_schema",
            ));
        }
        validate_identifier(&self.component_id, "component_id")?;
        validate_identifier(&self.source_identity.service_id, "service_id")?;
        validate_space_id(self.source_identity.space_id)?;
        validate_identifier(&self.source_identity.record_id, "record_id")?;
        if self.schema.is_empty() {
            return Err(DataOwnershipError::MalformedEncoding("component_schema"));
        }
        if self.renderer_requirements.executable_code_allowed
            || !self.renderer_requirements.inert_declarative_only
        {
            return Err(DataOwnershipError::ExecutableComponentDeferred);
        }
        validate_identifier(&self.renderer_requirements.renderer_kind, "renderer_kind")?;
        if self.accessible_fallback.role.trim().is_empty()
            || self.accessible_fallback.label.trim().is_empty()
            || self.accessible_fallback.summary_text.trim().is_empty()
        {
            return Err(DataOwnershipError::MalformedEncoding("accessible_fallback"));
        }
        self.edit_capabilities.allowed_fields.validate()?;
        if self.edit_capabilities.can_edit && !self.edit_capabilities.requires_owning_service_commit
        {
            return Err(DataOwnershipError::PermissionDenied {
                client_id: self.component_id.clone(),
                reason: "editable Live Components must commit through the owning service"
                    .to_string(),
            });
        }
        Ok(())
    }
}

/// Per-subscription bounded queue & coalescing settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubscriptionConfig {
    pub max_queue_len: usize,
    pub coalesce_updates: bool,
}

impl Default for SubscriptionConfig {
    fn default() -> Self {
        Self {
            max_queue_len: DEFAULT_SUBSCRIPTION_QUEUE_LIMIT,
            coalesce_updates: true,
        }
    }
}

/// Online vs. offline connection state of a live subscription.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewConnectionState {
    Online,
    Offline {
        last_seen_revision: u64,
        last_seen_bus_seq: u64,
    },
}

/// Observable status of a Live Component view (never claims `Live` during an outage or revocation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ComponentLiveStatus {
    Live {
        current_revision: u64,
    },
    Pinned {
        pinned_revision: u64,
    },
    ExportedDetached {
        exported_at_revision: u64,
    },
    OfflinePendingCatchUp {
        last_seen_revision: u64,
    },
    StaleOutage {
        last_known_revision: u64,
        reason: String,
    },
    Revoked {
        reason: String,
    },
}

/// Ordered revision notification delivered over [`super::live_components::LiveComponentBus`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComponentUpdateEvent {
    pub bus_sequence: u64,
    pub source_identity: ComponentSourceIdentity,
    pub record_revision: u64,
    pub content_sha256: String,
    pub payload_json: String,
    pub coalesced_from_count: u32,
    pub is_catch_up: bool,
}

/// Receipt proving revocation stopped updates, wiped protected cached content, and honestly
/// explained why previously exported copies cannot be remotely recalled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationCleanupReport {
    pub client_id: String,
    pub space_id: SpaceId,
    pub subscriptions_revoked: usize,
    pub updates_stopped: bool,
    pub protected_cache_bytes_wiped: usize,
    pub remaining_protected_cache_bytes: usize,
    pub exported_copies_present: usize,
    pub exported_copies_recallable: bool,
    pub non_recallable_explanation: String,
}

/// Live bus resource & memory counters (must return to `0` once every view closes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiveBusMetrics {
    pub active_subscriptions: usize,
    pub total_queued_events: usize,
    pub total_cached_bytes: usize,
    pub active_reference_edges: usize,
    pub total_coalesced_events: u64,
}
