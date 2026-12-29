// SPDX-License-Identifier: Apache-2.0
//! `#293` Live Components Subscription Bus (`rustic-live-components-v1`).
//!
//! Coordinates ordered revisions, in-place coalescing, DFS cyclic-reference loop detection
//! (`CyclicReferenceRejected`), bounded queues, exact-once offline catch-up from a known version,
//! explicit `StaleOutage` status, owning-service edit routing with conflict resolution, revocation
//! cache wiping with honest non-recallable export notices, and zero-leak teardown when views close.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_rusticfs::{BlockDevice, RusticFs};

pub use super::live_descriptor::{
    AccessibleFallback, ComponentDescriptor, ComponentLiveStatus, ComponentRevisionPolicy,
    ComponentSourceIdentity, ComponentUpdateEvent, EditCapabilities, LiveBusMetrics,
    RendererRequirements, RevocationCleanupReport, SubscriptionConfig, ViewConnectionState,
};
use super::records::{PersonalRecord, RecordPatch, UserOwnedRecordStore};
use super::records_codec::{encode_record_json, validate_patch_fields};
use super::{DataOwnershipError, SpaceId, validate_identifier};

#[derive(Clone, Debug)]
struct ViewSubscription {
    subscription_id: u64,
    client_id: String,
    descriptor: ComponentDescriptor,
    config: SubscriptionConfig,
    connection: ViewConnectionState,
    status: ComponentLiveStatus,
    last_delivered_revision: u64,
    cached_payload: Option<String>,
    queue: Vec<ComponentUpdateEvent>,
}

/// Pure `#![no_std]` subscription bus coordinating ordered revisions, coalescing, cycle rejection,
/// bounded queues, exact-once offline catch-up, outage visibility, and revocation cleanup.
#[derive(Clone, Debug, Default)]
pub struct LiveComponentBus {
    subscriptions: BTreeMap<u64, ViewSubscription>,
    reference_edges: BTreeMap<String, BTreeSet<String>>,
    outage_services: BTreeMap<String, String>,
    next_subscription_id: u64,
    bus_sequence: u64,
    total_coalesced_events: u64,
}

impl LiveComponentBus {
    /// Creates an empty Live Component subscription bus.
    pub fn new() -> Self {
        Self {
            subscriptions: BTreeMap::new(),
            reference_edges: BTreeMap::new(),
            outage_services: BTreeMap::new(),
            next_subscription_id: 1,
            bus_sequence: 0,
            total_coalesced_events: 0,
        }
    }

    /// Registers a validated inert [`ComponentDescriptor`] for `client_id` after verifying
    /// `ADR-0002` read authorization against the owning [`UserOwnedRecordStore`].
    pub fn register_view<D: BlockDevice>(
        &mut self,
        client_id: &str,
        mut descriptor: ComponentDescriptor,
        config: SubscriptionConfig,
        store: &UserOwnedRecordStore,
        fs: &RusticFs<D>,
        now_tick: u64,
    ) -> Result<u64, DataOwnershipError> {
        descriptor.validate()?;
        if config.max_queue_len == 0 {
            return Err(DataOwnershipError::MalformedEncoding("max_queue_len"));
        }
        let src = &descriptor.source_identity;
        let record = store.read_record(
            fs,
            client_id,
            src.space_id,
            src.record_type,
            &src.record_id,
            now_tick,
        )?;
        let initial_json = encode_record_json(&record);

        let (status, initial_rev) = match &mut descriptor.revision_policy {
            ComponentRevisionPolicy::LiveReference => {
                if let Some(reason) = self.outage_services.get(&src.service_id) {
                    (
                        ComponentLiveStatus::StaleOutage {
                            last_known_revision: record.revision,
                            reason: reason.clone(),
                        },
                        record.revision,
                    )
                } else {
                    (
                        ComponentLiveStatus::Live {
                            current_revision: record.revision,
                        },
                        record.revision,
                    )
                }
            }
            ComponentRevisionPolicy::PinnedReference {
                pinned_revision,
                pinned_digest,
            } => {
                if *pinned_revision == 0 {
                    *pinned_revision = record.revision;
                }
                if pinned_digest.is_empty() {
                    *pinned_digest = record.content_sha256.clone();
                }
                (
                    ComponentLiveStatus::Pinned {
                        pinned_revision: *pinned_revision,
                    },
                    *pinned_revision,
                )
            }
            ComponentRevisionPolicy::ExportedCopy {
                exported_at_revision,
                exported_digest,
                non_recallable_notice,
            } => {
                if *exported_at_revision == 0 {
                    *exported_at_revision = record.revision;
                }
                if exported_digest.is_empty() {
                    *exported_digest = record.content_sha256.clone();
                }
                if non_recallable_notice.is_empty() {
                    *non_recallable_notice =
                        "Exported copies are detached files outside bus authority and cannot be remotely recalled upon revocation.".to_string();
                }
                (
                    ComponentLiveStatus::ExportedDetached {
                        exported_at_revision: *exported_at_revision,
                    },
                    *exported_at_revision,
                )
            }
        };

        let subscription_id = self.next_subscription_id;
        self.next_subscription_id += 1;
        self.subscriptions.insert(
            subscription_id,
            ViewSubscription {
                subscription_id,
                client_id: client_id.to_string(),
                descriptor,
                config,
                connection: ViewConnectionState::Online,
                status,
                last_delivered_revision: initial_rev,
                cached_payload: Some(initial_json),
                queue: Vec::new(),
            },
        );
        Ok(subscription_id)
    }

    /// Adds a directed embed/reference link `parent_component_id -> child_component_id`,
    /// rejecting direct self-loops and indirect cycles with [`DataOwnershipError::CyclicReferenceRejected`].
    pub fn add_reference_edge(
        &mut self,
        parent_component_id: &str,
        child_component_id: &str,
    ) -> Result<(), DataOwnershipError> {
        validate_identifier(parent_component_id, "parent_component_id")?;
        validate_identifier(child_component_id, "child_component_id")?;

        if parent_component_id == child_component_id {
            return Err(DataOwnershipError::CyclicReferenceRejected {
                cycle_path: vec![
                    parent_component_id.to_string(),
                    child_component_id.to_string(),
                ],
            });
        }

        if let Some(mut path) = self.find_path(child_component_id, parent_component_id) {
            let mut cycle = vec![parent_component_id.to_string()];
            cycle.append(&mut path);
            return Err(DataOwnershipError::CyclicReferenceRejected { cycle_path: cycle });
        }

        self.reference_edges
            .entry(parent_component_id.to_string())
            .or_default()
            .insert(child_component_id.to_string());
        Ok(())
    }

    fn find_path(&self, start: &str, goal: &str) -> Option<Vec<String>> {
        let mut visited = BTreeSet::new();
        let mut stack: Vec<(String, Vec<String>)> =
            vec![(start.to_string(), vec![start.to_string()])];
        while let Some((node, path)) = stack.pop() {
            if node == goal {
                return Some(path);
            }
            if !visited.insert(node.clone()) {
                continue;
            }
            if let Some(neighbors) = self.reference_edges.get(&node) {
                for next in neighbors {
                    let mut next_path = path.clone();
                    next_path.push(next.clone());
                    stack.push((next.clone(), next_path));
                }
            }
        }
        None
    }

    /// Publishes an authoritative revision from the owning service to all online `LiveReference`
    /// subscriptions matching `source_identity`.
    pub fn publish_record_revision(
        &mut self,
        source_identity: &ComponentSourceIdentity,
        record: &PersonalRecord,
    ) -> Result<usize, DataOwnershipError> {
        if self
            .outage_services
            .contains_key(&source_identity.service_id)
        {
            return Ok(0);
        }

        for sub in self.subscriptions.values() {
            if !Self::is_deliverable_live_sub(sub, source_identity, record.revision) {
                continue;
            }
            let can_coalesce = sub.config.coalesce_updates
                && sub
                    .queue
                    .iter()
                    .any(|e| &e.source_identity == source_identity);
            if !can_coalesce && sub.queue.len() >= sub.config.max_queue_len {
                return Err(DataOwnershipError::QueueCapacityExceeded {
                    subscription_id: sub.subscription_id,
                    max_queue: sub.config.max_queue_len,
                });
            }
        }

        self.bus_sequence += 1;
        let seq = self.bus_sequence;
        let payload_json = encode_record_json(record);
        let mut delivered = 0usize;

        for sub in self.subscriptions.values_mut() {
            if !Self::is_deliverable_live_sub(sub, source_identity, record.revision) {
                continue;
            }
            if sub.config.coalesce_updates
                && let Some(existing) = sub
                    .queue
                    .iter_mut()
                    .find(|e| &e.source_identity == source_identity)
            {
                existing.bus_sequence = seq;
                existing.record_revision = record.revision;
                existing.content_sha256 = record.content_sha256.clone();
                existing.payload_json = payload_json.clone();
                existing.coalesced_from_count += 1;
                self.total_coalesced_events += 1;
                delivered += 1;
                continue;
            }
            sub.queue.push(ComponentUpdateEvent {
                bus_sequence: seq,
                source_identity: source_identity.clone(),
                record_revision: record.revision,
                content_sha256: record.content_sha256.clone(),
                payload_json: payload_json.clone(),
                coalesced_from_count: 1,
                is_catch_up: false,
            });
            delivered += 1;
        }
        Ok(delivered)
    }

    fn is_deliverable_live_sub(
        sub: &ViewSubscription,
        source_identity: &ComponentSourceIdentity,
        incoming_revision: u64,
    ) -> bool {
        matches!(
            sub.descriptor.revision_policy,
            ComponentRevisionPolicy::LiveReference
        ) && matches!(sub.connection, ViewConnectionState::Online)
            && matches!(sub.status, ComponentLiveStatus::Live { .. })
            && &sub.descriptor.source_identity == source_identity
            && incoming_revision > sub.last_delivered_revision
    }

    /// Drains ordered queued update events for `subscription_id` and updates its cached view state.
    pub fn drain_events(
        &mut self,
        subscription_id: u64,
    ) -> Result<Vec<ComponentUpdateEvent>, DataOwnershipError> {
        let sub = self
            .subscriptions
            .get_mut(&subscription_id)
            .ok_or(DataOwnershipError::SubscriptionNotFound { subscription_id })?;
        if matches!(sub.status, ComponentLiveStatus::Revoked { .. }) {
            return Err(DataOwnershipError::SubscriptionRevoked { subscription_id });
        }
        let events = core::mem::take(&mut sub.queue);
        if let Some(last) = events.last() {
            sub.last_delivered_revision = last.record_revision;
            sub.cached_payload = Some(last.payload_json.clone());
            if matches!(sub.status, ComponentLiveStatus::Live { .. }) {
                sub.status = ComponentLiveStatus::Live {
                    current_revision: last.record_revision,
                };
            }
        }
        Ok(events)
    }

    /// Transitions a `LiveReference` view offline, discarding pending queue items so disconnected
    /// views never accumulate unbounded memory.
    pub fn set_view_offline(&mut self, subscription_id: u64) -> Result<u64, DataOwnershipError> {
        let sub = self
            .subscriptions
            .get_mut(&subscription_id)
            .ok_or(DataOwnershipError::SubscriptionNotFound { subscription_id })?;
        if matches!(sub.status, ComponentLiveStatus::Revoked { .. }) {
            return Err(DataOwnershipError::SubscriptionRevoked { subscription_id });
        }
        if !matches!(
            sub.descriptor.revision_policy,
            ComponentRevisionPolicy::LiveReference
        ) {
            return Err(DataOwnershipError::PinnedReferenceImmutable {
                component_id: sub.descriptor.component_id.clone(),
            });
        }
        let last_rev = sub.last_delivered_revision;
        sub.queue.clear();
        sub.connection = ViewConnectionState::Offline {
            last_seen_revision: last_rev,
            last_seen_bus_seq: self.bus_sequence,
        };
        sub.status = ComponentLiveStatus::OfflinePendingCatchUp {
            last_seen_revision: last_rev,
        };
        Ok(last_rev)
    }

    /// Reconnects an offline view from `known_revision`, catching up **strictly once** against
    /// the owning service after re-checking `ADR-0002` read authorization.
    pub fn catch_up_from_version<D: BlockDevice>(
        &mut self,
        subscription_id: u64,
        known_revision: u64,
        store: &UserOwnedRecordStore,
        fs: &RusticFs<D>,
        now_tick: u64,
    ) -> Result<Option<ComponentUpdateEvent>, DataOwnershipError> {
        let (client_id, src, cursor, is_outage) = {
            let sub = self
                .subscriptions
                .get(&subscription_id)
                .ok_or(DataOwnershipError::SubscriptionNotFound { subscription_id })?;
            if matches!(sub.status, ComponentLiveStatus::Revoked { .. }) {
                return Err(DataOwnershipError::SubscriptionRevoked { subscription_id });
            }
            if !matches!(
                sub.descriptor.revision_policy,
                ComponentRevisionPolicy::LiveReference
            ) {
                return Err(DataOwnershipError::PinnedReferenceImmutable {
                    component_id: sub.descriptor.component_id.clone(),
                });
            }
            let outage = self
                .outage_services
                .get(&sub.descriptor.source_identity.service_id)
                .cloned();
            (
                sub.client_id.clone(),
                sub.descriptor.source_identity.clone(),
                known_revision.max(sub.last_delivered_revision),
                outage,
            )
        };

        if let Some(reason) = is_outage {
            if let Some(sub) = self.subscriptions.get_mut(&subscription_id) {
                sub.status = ComponentLiveStatus::StaleOutage {
                    last_known_revision: sub.last_delivered_revision,
                    reason,
                };
            }
            return Ok(None);
        }

        let current = store.read_record(
            fs,
            &client_id,
            src.space_id,
            src.record_type,
            &src.record_id,
            now_tick,
        )?;
        let payload_json = encode_record_json(&current);

        let sub = self
            .subscriptions
            .get_mut(&subscription_id)
            .ok_or(DataOwnershipError::SubscriptionNotFound { subscription_id })?;
        sub.connection = ViewConnectionState::Online;

        if current.revision <= cursor {
            sub.status = ComponentLiveStatus::Live {
                current_revision: sub.last_delivered_revision,
            };
            return Ok(None);
        }

        self.bus_sequence += 1;
        sub.last_delivered_revision = current.revision;
        sub.cached_payload = Some(payload_json.clone());
        sub.status = ComponentLiveStatus::Live {
            current_revision: current.revision,
        };
        Ok(Some(ComponentUpdateEvent {
            bus_sequence: self.bus_sequence,
            source_identity: src,
            record_revision: current.revision,
            content_sha256: current.content_sha256,
            payload_json,
            coalesced_from_count: 1,
            is_catch_up: true,
        }))
    }

    /// Marks `service_id` as undergoing an outage (`StaleOutage`) or recovered.
    pub fn set_source_outage(&mut self, service_id: &str, in_outage: bool, reason: &str) -> usize {
        if in_outage {
            self.outage_services
                .insert(service_id.to_string(), reason.to_string());
        } else {
            self.outage_services.remove(service_id);
        }
        let mut affected = 0usize;
        for sub in self.subscriptions.values_mut() {
            if sub.descriptor.source_identity.service_id != service_id
                || !matches!(
                    sub.descriptor.revision_policy,
                    ComponentRevisionPolicy::LiveReference
                )
                || matches!(sub.status, ComponentLiveStatus::Revoked { .. })
            {
                continue;
            }
            sub.status = if in_outage {
                ComponentLiveStatus::StaleOutage {
                    last_known_revision: sub.last_delivered_revision,
                    reason: reason.to_string(),
                }
            } else {
                match sub.connection {
                    ViewConnectionState::Online => ComponentLiveStatus::Live {
                        current_revision: sub.last_delivered_revision,
                    },
                    ViewConnectionState::Offline {
                        last_seen_revision, ..
                    } => ComponentLiveStatus::OfflinePendingCatchUp { last_seen_revision },
                }
            };
            affected += 1;
        }
        affected
    }

    /// Routes an edit from a Live Component directly through the owning [`UserOwnedRecordStore`]
    /// with full `ADR-0002` checks and `ConcurrentRevisionConflict` detection, then publishes the
    /// committed revision to all online live views.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_component_edit<D: BlockDevice>(
        &mut self,
        subscription_id: u64,
        store: &mut UserOwnedRecordStore,
        fs: &mut RusticFs<D>,
        expected_revision: u64,
        patch: &RecordPatch,
        now_tick: u64,
    ) -> Result<PersonalRecord, DataOwnershipError> {
        let (client_id, src) = {
            let sub = self
                .subscriptions
                .get(&subscription_id)
                .ok_or(DataOwnershipError::SubscriptionNotFound { subscription_id })?;
            if matches!(sub.status, ComponentLiveStatus::Revoked { .. }) {
                return Err(DataOwnershipError::SubscriptionRevoked { subscription_id });
            }
            match &sub.descriptor.revision_policy {
                ComponentRevisionPolicy::PinnedReference { .. } => {
                    return Err(DataOwnershipError::PinnedReferenceImmutable {
                        component_id: sub.descriptor.component_id.clone(),
                    });
                }
                ComponentRevisionPolicy::ExportedCopy { .. } => {
                    return Err(DataOwnershipError::ExportedCopyCannotBeRecalled {
                        component_id: sub.descriptor.component_id.clone(),
                    });
                }
                ComponentRevisionPolicy::LiveReference => {}
            }
            if !sub.descriptor.edit_capabilities.can_edit {
                return Err(DataOwnershipError::PermissionDenied {
                    client_id: sub.client_id.clone(),
                    reason: format!("component '{}' is read-only", sub.descriptor.component_id),
                });
            }
            validate_patch_fields(&sub.descriptor.edit_capabilities.allowed_fields, patch)?;
            (
                sub.client_id.clone(),
                sub.descriptor.source_identity.clone(),
            )
        };

        let updated = store.update_record(
            fs,
            &client_id,
            src.space_id,
            src.record_type,
            &src.record_id,
            expected_revision,
            patch,
            now_tick,
        )?;
        self.publish_record_revision(&src, &updated)?;
        Ok(updated)
    }

    /// Revokes every subscription held by `client_id` in `space_id`: stops updates immediately,
    /// wipes all protected cached payloads, and returns an honest explanation of why previously
    /// created `ExportedCopy` snapshots cannot be recalled.
    pub fn revoke_client_subscriptions(
        &mut self,
        client_id: &str,
        space_id: SpaceId,
        reason: &str,
    ) -> RevocationCleanupReport {
        let mut subscriptions_revoked = 0usize;
        let mut protected_cache_bytes_wiped = 0usize;
        let mut exported_copies_present = 0usize;

        for sub in self.subscriptions.values_mut() {
            if sub.client_id != client_id || sub.descriptor.source_identity.space_id != space_id {
                continue;
            }
            match sub.descriptor.revision_policy {
                ComponentRevisionPolicy::ExportedCopy { .. } => {
                    exported_copies_present += 1;
                }
                ComponentRevisionPolicy::LiveReference
                | ComponentRevisionPolicy::PinnedReference { .. } => {
                    if let Some(payload) = sub.cached_payload.take() {
                        protected_cache_bytes_wiped += payload.len();
                    }
                    for ev in sub.queue.drain(..) {
                        protected_cache_bytes_wiped += ev.payload_json.len();
                    }
                    sub.status = ComponentLiveStatus::Revoked {
                        reason: reason.to_string(),
                    };
                    subscriptions_revoked += 1;
                }
            }
        }

        let remaining_protected_cache_bytes: usize = self
            .subscriptions
            .values()
            .filter(|s| {
                s.client_id == client_id
                    && s.descriptor.source_identity.space_id == space_id
                    && !matches!(
                        s.descriptor.revision_policy,
                        ComponentRevisionPolicy::ExportedCopy { .. }
                    )
            })
            .map(|s| {
                s.cached_payload.as_ref().map_or(0, String::len)
                    + s.queue.iter().map(|e| e.payload_json.len()).sum::<usize>()
            })
            .sum();

        let non_recallable_explanation = format!(
            "Revocation stopped live updates and wiped {protected_cache_bytes_wiped} bytes of protected cache for '{client_id}'; {exported_copies_present} previously exported copy/copies cannot be remotely recalled because ExportedCopy writes detached user-held files outside subscription bus authority."
        );

        RevocationCleanupReport {
            client_id: client_id.to_string(),
            space_id,
            subscriptions_revoked,
            updates_stopped: true,
            protected_cache_bytes_wiped,
            remaining_protected_cache_bytes,
            exported_copies_present,
            exported_copies_recallable: false,
            non_recallable_explanation,
        }
    }

    /// Closes a view, freeing its queue, cached payload, and incident reference graph edges.
    pub fn close_view(&mut self, subscription_id: u64) -> Result<(), DataOwnershipError> {
        let sub = self
            .subscriptions
            .remove(&subscription_id)
            .ok_or(DataOwnershipError::SubscriptionNotFound { subscription_id })?;
        let cid = &sub.descriptor.component_id;
        self.reference_edges.remove(cid);
        let mut empty_parents = Vec::new();
        for (parent, children) in &mut self.reference_edges {
            children.remove(cid);
            if children.is_empty() {
                empty_parents.push(parent.clone());
            }
        }
        for p in empty_parents {
            self.reference_edges.remove(&p);
        }
        Ok(())
    }

    pub fn view_status(
        &self,
        subscription_id: u64,
    ) -> Result<&ComponentLiveStatus, DataOwnershipError> {
        self.subscriptions
            .get(&subscription_id)
            .map(|s| &s.status)
            .ok_or(DataOwnershipError::SubscriptionNotFound { subscription_id })
    }

    pub fn view_revision(&self, subscription_id: u64) -> Result<u64, DataOwnershipError> {
        self.subscriptions
            .get(&subscription_id)
            .map(|s| s.last_delivered_revision)
            .ok_or(DataOwnershipError::SubscriptionNotFound { subscription_id })
    }

    pub fn view_cached_payload(
        &self,
        subscription_id: u64,
    ) -> Result<Option<&str>, DataOwnershipError> {
        self.subscriptions
            .get(&subscription_id)
            .map(|s| s.cached_payload.as_deref())
            .ok_or(DataOwnershipError::SubscriptionNotFound { subscription_id })
    }

    pub fn metrics(&self) -> LiveBusMetrics {
        let total_queued_events = self.subscriptions.values().map(|s| s.queue.len()).sum();
        let total_cached_bytes = self
            .subscriptions
            .values()
            .map(|s| {
                s.cached_payload.as_ref().map_or(0, String::len)
                    + s.queue.iter().map(|e| e.payload_json.len()).sum::<usize>()
            })
            .sum();
        let active_reference_edges = self.reference_edges.values().map(BTreeSet::len).sum();
        LiveBusMetrics {
            active_subscriptions: self.subscriptions.len(),
            total_queued_events,
            total_cached_bytes,
            active_reference_edges,
            total_coalesced_events: self.total_coalesced_events,
        }
    }
}
