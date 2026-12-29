// SPDX-License-Identifier: Apache-2.0
//! Keyboard-accessible Action Picker, synthetic large-catalog benchmark, pinned previews,
//! and post-preview live-reauthorized dispatch (`#263`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::continuum_privacy::is_hard_excluded_path;

use super::detect::ContentType;
use super::invoice::{
    DuplicateInvoiceMatch, InvoiceComparison, InvoiceDocument, ScopedObject, compare_invoices,
    detect_duplicate_invoices, extract_invoice,
};
use super::registry::{CollisionResolution, LivingObjectRegistry, ObjectHandlerDesc};
use super::{
    EffectClass, ExecutionLocation, LIVING_OBJECTS_MAX_SCHEMA_VERSION,
    LIVING_OBJECTS_MIN_SCHEMA_VERSION, LIVING_OBJECTS_SCHEMA, LivingActionGrant, LivingObjectError,
    MAX_SELECTION_OBJECTS, ObjectMetaTag,
};

/// Summary warning surfaced by [`ActionPickerView`] when explicit handler choice is needed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollisionWarning {
    pub content_type: ContentType,
    pub action_id: String,
    pub competing_handler_ids: Vec<String>,
}

/// Concrete reason why a discovered picker entry is disabled (fail-closed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DisabledReason {
    IncompatibleVersion {
        handler_schema_version: u32,
        supported_min: u32,
        supported_max: u32,
    },
    OversizedInput {
        actual_bytes: usize,
        max_bytes: usize,
    },
    SelectionCountMismatch {
        selected: usize,
        min: usize,
        max: usize,
    },
    MissingGrant,
    RemoteEnrichmentUnauthorized,
    MalformedInput,
    ExtensionMismatch,
    ProtectedPathExcluded,
}

impl DisabledReason {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::IncompatibleVersion { .. } => "incompatible_version",
            Self::OversizedInput { .. } => "oversized_input",
            Self::SelectionCountMismatch { .. } => "selection_count_mismatch",
            Self::MissingGrant => "missing_grant",
            Self::RemoteEnrichmentUnauthorized => "remote_enrichment_unauthorized",
            Self::MalformedInput => "malformed_input",
            Self::ExtensionMismatch => "extension_mismatch",
            Self::ProtectedPathExcluded => "protected_path_excluded",
        }
    }
}

/// One keyboard-indexed action row in [`ActionPickerView`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionPickerEntry {
    pub keyboard_index: usize,
    pub shortcut_hint: String,
    pub handler_id: String,
    pub action_id: String,
    pub label: String,
    pub provider_identity: String,
    pub execution_location: ExecutionLocation,
    pub execution_badge: &'static str,
    pub effect_class: EffectClass,
    pub confirmation_required: bool,
    pub enabled: bool,
    pub disabled_reason: Option<DisabledReason>,
    pub is_default: bool,
    pub collision: CollisionResolution,
    pub preview_summary: String,
}

/// Keyboard-accessible Action Picker output produced strictly from metadata tags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionPickerView {
    pub schema_version: String,
    pub catalog_generation: u64,
    pub content_bytes_sent_during_discovery: usize,
    pub selected_count: usize,
    pub entries: Vec<ActionPickerEntry>,
    pub collisions: Vec<CollisionWarning>,
}

impl ActionPickerView {
    /// Selects an entry by its 1-based keyboard index (`1..=entries.len()`).
    pub fn select_by_index(&self, keyboard_index: usize) -> Option<&ActionPickerEntry> {
        self.entries
            .iter()
            .find(|e| e.keyboard_index == keyboard_index)
    }

    /// Returns the next enabled entry index after `current` (wrapping cleanly).
    pub fn next_enabled_index(&self, current: usize) -> Option<usize> {
        self.entries
            .iter()
            .find(|e| e.keyboard_index > current && e.enabled)
            .or_else(|| self.entries.iter().find(|e| e.enabled))
            .map(|e| e.keyboard_index)
    }

    /// Renders a deterministic plain-text keyboard picker menu with provider & local/remote badges.
    pub fn render_keyboard_menu(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Living Objects Action Picker ({}, gen={}, selected={}, discovery_bytes_sent={})",
            self.schema_version,
            self.catalog_generation,
            self.selected_count,
            self.content_bytes_sent_during_discovery
        );
        for e in &self.entries {
            let default_mark = if e.is_default { " [DEFAULT]" } else { "" };
            let confirm_mark = if e.confirmation_required {
                " [CONFIRM]"
            } else {
                ""
            };
            let status = match &e.disabled_reason {
                None => String::from("READY"),
                Some(reason) => format!("DISABLED({})", reason.code()),
            };
            let _ = writeln!(
                out,
                "[{}] {} {} {}{}{} — by {} ({}) — {}",
                e.shortcut_hint,
                e.execution_badge,
                e.label,
                status,
                default_mark,
                confirm_mark,
                e.provider_identity,
                e.effect_class.as_str(),
                e.preview_summary
            );
        }
        out
    }
}

/// Benchmark telemetry returned by [`measure_picker_latency`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PickerLatencyReport {
    pub catalog_size: usize,
    pub iterations: usize,
    pub elapsed_us: u64,
    pub avg_us_per_discovery: u64,
    pub matched_entries: usize,
    pub content_bytes_sent_during_discovery: usize,
    pub deterministic_order_verified: bool,
}

/// Preview record created before live dispatch, pinning catalog generation, objects, and revisions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LivingActionPreview {
    pub schema_version: String,
    pub handler_id: String,
    pub action_id: String,
    pub provider_identity: String,
    pub catalog_generation: u64,
    pub effect_class: EffectClass,
    pub execution_location: ExecutionLocation,
    pub confirmation_required: bool,
    pub selected_object_ids: Vec<String>,
    pub selected_paths: Vec<String>,
    pub selected_revisions: Vec<String>,
    pub summary: String,
}

/// Result of dispatching a validated living-object action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LivingActionOutcome {
    InvoiceExtracted(InvoiceDocument),
    InvoicesCompared(InvoiceComparison),
    DuplicatesChecked {
        matches: Vec<DuplicateInvoiceMatch>,
        inspected_count: usize,
    },
    AccountingWriteStaged {
        handler_id: String,
        action_id: String,
        confirmed_by_human: bool,
        affected_objects: Vec<String>,
        summary: String,
    },
    MetadataSummary {
        handler_id: String,
        summary: String,
    },
}

/// Discovers keyboard-indexed living object actions using ONLY bounded metadata tags.
///
/// Strictly enforces `content_bytes_sent_during_discovery == 0`.
pub fn discover_object_actions(
    registry: &mut LivingObjectRegistry,
    objects: &[ObjectMetaTag],
    grant: &LivingActionGrant,
) -> ActionPickerView {
    if objects.is_empty() || objects.len() > MAX_SELECTION_OBJECTS {
        return ActionPickerView {
            schema_version: String::from(LIVING_OBJECTS_SCHEMA),
            catalog_generation: registry.catalog_generation(),
            content_bytes_sent_during_discovery: 0,
            selected_count: objects.len(),
            entries: Vec::new(),
            collisions: Vec::new(),
        };
    }

    let primary_type = objects[0].content_type;
    let total_bytes: usize = objects
        .iter()
        .fold(0usize, |acc, o| acc.saturating_add(o.byte_len));
    let any_protected = objects
        .iter()
        .any(|o| is_hard_excluded_path(&o.path).is_some());
    let any_mismatch = objects.iter().any(|o| o.extension_mismatch);
    let any_malformed = objects.iter().any(|o| o.malformed);

    let mut entries = Vec::new();
    let mut collision_warnings: BTreeMap<(ContentType, String), Vec<String>> = BTreeMap::new();
    let mut matched_ids = Vec::new();

    for handler in &registry.handlers {
        if !handler.supports_all_types(objects) {
            continue;
        }
        matched_ids.push(handler.handler_id.clone());
        let collision = registry.resolve_collision(primary_type, &handler.action_id);
        if let CollisionResolution::ExplicitChoiceRequired {
            ref competing_handler_ids,
        } = collision
        {
            collision_warnings.insert(
                (primary_type, handler.action_id.clone()),
                competing_handler_ids.clone(),
            );
        }

        let disabled_reason = evaluate_handler_disabled_reason(
            handler,
            objects,
            total_bytes,
            any_protected,
            any_mismatch,
            any_malformed,
            grant,
        );
        let enabled = disabled_reason.is_none();

        let is_default = match &collision {
            CollisionResolution::Unique => enabled,
            CollisionResolution::PinnedPreference {
                preferred_handler_id,
                ..
            } => enabled && preferred_handler_id == &handler.handler_id,
            CollisionResolution::ExplicitChoiceRequired { .. } => false,
        };

        entries.push(ActionPickerEntry {
            keyboard_index: 0,
            shortcut_hint: String::new(),
            handler_id: handler.handler_id.clone(),
            action_id: handler.action_id.clone(),
            label: handler.label.clone(),
            provider_identity: handler.provider_identity(),
            execution_location: handler.execution_location,
            execution_badge: handler.execution_location.badge(),
            effect_class: handler.effect_class,
            confirmation_required: handler.confirmation_required,
            enabled,
            disabled_reason,
            is_default,
            collision,
            preview_summary: format!("{} ({} selected)", handler.preview_template, objects.len()),
        });
    }

    entries.sort_by(|a, b| {
        b.enabled
            .cmp(&a.enabled)
            .then_with(|| b.is_default.cmp(&a.is_default))
            .then_with(|| a.execution_location.cmp(&b.execution_location))
            .then_with(|| a.action_id.cmp(&b.action_id))
            .then_with(|| a.handler_id.cmp(&b.handler_id))
    });

    for (idx, entry) in entries.iter_mut().enumerate() {
        let key_idx = idx + 1;
        entry.keyboard_index = key_idx;
        entry.shortcut_hint = if key_idx <= 9 {
            format!("{key_idx}")
        } else {
            format!("Alt+{key_idx}")
        };
    }

    registry.record_cache_key(objects, &matched_ids);

    let collisions = collision_warnings
        .into_iter()
        .map(
            |((content_type, action_id), competing_handler_ids)| CollisionWarning {
                content_type,
                action_id,
                competing_handler_ids,
            },
        )
        .collect();

    ActionPickerView {
        schema_version: String::from(LIVING_OBJECTS_SCHEMA),
        catalog_generation: registry.catalog_generation(),
        content_bytes_sent_during_discovery: 0,
        selected_count: objects.len(),
        entries,
        collisions,
    }
}

/// Benchmarks picker discovery latency over a large synthetic catalog using a caller-supplied
/// `#![no_std]` microsecond clock closure, verifying deterministic ordering and zero sent bytes.
pub fn measure_picker_latency<F>(
    registry: &mut LivingObjectRegistry,
    objects: &[ObjectMetaTag],
    grant: &LivingActionGrant,
    iterations: usize,
    mut now_us: F,
) -> PickerLatencyReport
where
    F: FnMut() -> u64,
{
    let runs = iterations.max(1);
    let start = now_us();
    let mut baseline_order: Option<Vec<String>> = None;
    let mut deterministic_order_verified = true;
    let mut matched_entries = 0usize;
    let mut total_bytes_sent = 0usize;

    for _ in 0..runs {
        let view = discover_object_actions(registry, objects, grant);
        total_bytes_sent =
            total_bytes_sent.saturating_add(view.content_bytes_sent_during_discovery);
        matched_entries = view.entries.len();
        let order: Vec<String> = view.entries.iter().map(|e| e.handler_id.clone()).collect();
        match &baseline_order {
            None => baseline_order = Some(order),
            Some(expected) if expected != &order => deterministic_order_verified = false,
            Some(_) => {}
        }
    }

    let elapsed_us = now_us().saturating_sub(start);
    let avg_us_per_discovery = elapsed_us / (runs as u64);

    PickerLatencyReport {
        catalog_size: registry.handler_count(),
        iterations: runs,
        elapsed_us,
        avg_us_per_discovery,
        matched_entries,
        content_bytes_sent_during_discovery: total_bytes_sent,
        deterministic_order_verified,
    }
}

/// Builds a pinned preview before executing a living-object action.
pub fn preview_living_action(
    registry: &LivingObjectRegistry,
    handler_id: &str,
    objects: &[ObjectMetaTag],
    grant: &LivingActionGrant,
) -> Result<LivingActionPreview, LivingObjectError> {
    if objects.is_empty() {
        return Err(LivingObjectError::EmptySelection);
    }
    let handler = registry
        .get_handler(handler_id)
        .ok_or(LivingObjectError::HandlerNotFound)?;
    if !handler.supports_all_types(objects) {
        return Err(LivingObjectError::UnsupportedContentType);
    }
    let total_bytes: usize = objects
        .iter()
        .fold(0usize, |acc, o| acc.saturating_add(o.byte_len));
    let any_protected = objects
        .iter()
        .any(|o| is_hard_excluded_path(&o.path).is_some());
    let any_mismatch = objects.iter().any(|o| o.extension_mismatch);
    let any_malformed = objects.iter().any(|o| o.malformed);

    if let Some(reason) = evaluate_handler_disabled_reason(
        handler,
        objects,
        total_bytes,
        any_protected,
        any_mismatch,
        any_malformed,
        grant,
    ) {
        return Err(map_disabled_to_error(reason));
    }

    Ok(LivingActionPreview {
        schema_version: String::from(LIVING_OBJECTS_SCHEMA),
        handler_id: handler.handler_id.clone(),
        action_id: handler.action_id.clone(),
        provider_identity: handler.provider_identity(),
        catalog_generation: registry.catalog_generation(),
        effect_class: handler.effect_class,
        execution_location: handler.execution_location,
        confirmation_required: handler.confirmation_required,
        selected_object_ids: objects.iter().map(|o| o.object_id.clone()).collect(),
        selected_paths: objects.iter().map(|o| o.path.clone()).collect(),
        selected_revisions: objects.iter().map(|o| o.revision_id.clone()).collect(),
        summary: format!(
            "{} {} on {} object(s) via {}",
            handler.execution_location.badge(),
            handler.label,
            objects.len(),
            handler.provider_identity()
        ),
    })
}

/// Dispatches a previewed living-object action AFTER re-checking live `ADR-0002` grants,
/// catalog generation, confirmation state, and exact object revisions.
///
/// Post-preview grant revocation fails closed with [`LivingObjectError::GrantRevokedAfterPreview`]
/// and NEVER modifies original objects.
pub fn dispatch_living_action(
    registry: &LivingObjectRegistry,
    preview: &LivingActionPreview,
    scoped_objects: &[ScopedObject],
    live_grant: &LivingActionGrant,
    human_confirmed: bool,
) -> Result<LivingActionOutcome, LivingObjectError> {
    if registry.catalog_generation() != preview.catalog_generation {
        return Err(LivingObjectError::StaleCatalogGeneration);
    }
    let handler = registry
        .get_handler(&preview.handler_id)
        .ok_or(LivingObjectError::HandlerNotFound)?;
    if !handler.is_schema_compatible() {
        return Err(LivingObjectError::IncompatibleSchemaVersion);
    }

    if scoped_objects.len() != preview.selected_object_ids.len() {
        return Err(LivingObjectError::SelectionMismatchAfterPreview);
    }
    for (idx, obj) in scoped_objects.iter().enumerate() {
        if obj.meta.object_id != preview.selected_object_ids[idx]
            || obj.meta.path != preview.selected_paths[idx]
        {
            return Err(LivingObjectError::SelectionMismatchAfterPreview);
        }
        if obj.meta.revision_id != preview.selected_revisions[idx] {
            return Err(LivingObjectError::RevisionChangedAfterPreview);
        }
        if is_hard_excluded_path(&obj.meta.path).is_some() {
            return Err(LivingObjectError::ProtectedPathExcluded);
        }
        if obj.meta.extension_mismatch {
            return Err(LivingObjectError::ExtensionMismatchRejected);
        }
        if obj.meta.malformed {
            return Err(LivingObjectError::MalformedInput);
        }
    }

    if handler.execution_location == ExecutionLocation::RemoteModelEnrichment
        && !live_grant.remote_enrichment_authorized
    {
        return Err(LivingObjectError::RemoteEnrichmentDenied);
    }
    for obj in scoped_objects {
        if !live_grant.authorizes_object(&obj.meta.path, handler.required_actions) {
            return Err(LivingObjectError::GrantRevokedAfterPreview);
        }
    }
    for scope in &handler.required_scopes {
        if !live_grant.authorizes_extra_scope(scope) {
            return Err(LivingObjectError::GrantRevokedAfterPreview);
        }
    }

    if (handler.confirmation_required || handler.effect_class.requires_mandatory_confirmation())
        && !human_confirmed
    {
        return Err(LivingObjectError::ConfirmationRequired);
    }

    match handler.action_id.as_str() {
        "extract_invoice" => Ok(LivingActionOutcome::InvoiceExtracted(extract_invoice(
            &scoped_objects[0],
        )?)),
        "compare_invoices" => {
            if scoped_objects.len() != 2 {
                return Err(LivingObjectError::SelectionCountMismatch);
            }
            let left = extract_invoice(&scoped_objects[0])?;
            let right = extract_invoice(&scoped_objects[1])?;
            Ok(LivingActionOutcome::InvoicesCompared(compare_invoices(
                &left, &right,
            )))
        }
        "detect_duplicate_invoices" => {
            let mut docs = Vec::with_capacity(scoped_objects.len());
            for obj in scoped_objects {
                docs.push(extract_invoice(obj)?);
            }
            let matches = detect_duplicate_invoices(&docs);
            Ok(LivingActionOutcome::DuplicatesChecked {
                matches,
                inspected_count: docs.len(),
            })
        }
        _ if handler.effect_class == EffectClass::AccountingWrite => {
            Ok(LivingActionOutcome::AccountingWriteStaged {
                handler_id: handler.handler_id.clone(),
                action_id: handler.action_id.clone(),
                confirmed_by_human: human_confirmed,
                affected_objects: preview.selected_object_ids.clone(),
                summary: format!(
                    "Confirmed {} for {} object(s)",
                    handler.action_id,
                    scoped_objects.len()
                ),
            })
        }
        _ => Ok(LivingActionOutcome::MetadataSummary {
            handler_id: handler.handler_id.clone(),
            summary: format!(
                "{} processed {} scoped object(s)",
                handler.action_id,
                scoped_objects.len()
            ),
        }),
    }
}

fn evaluate_handler_disabled_reason(
    handler: &ObjectHandlerDesc,
    objects: &[ObjectMetaTag],
    total_bytes: usize,
    any_protected: bool,
    any_mismatch: bool,
    any_malformed: bool,
    grant: &LivingActionGrant,
) -> Option<DisabledReason> {
    if any_protected {
        return Some(DisabledReason::ProtectedPathExcluded);
    }
    if !handler.is_schema_compatible() {
        return Some(DisabledReason::IncompatibleVersion {
            handler_schema_version: handler.schema_version,
            supported_min: LIVING_OBJECTS_MIN_SCHEMA_VERSION,
            supported_max: LIVING_OBJECTS_MAX_SCHEMA_VERSION,
        });
    }
    if any_mismatch {
        return Some(DisabledReason::ExtensionMismatch);
    }
    if any_malformed {
        return Some(DisabledReason::MalformedInput);
    }
    if objects.len() < handler.min_selection || objects.len() > handler.max_selection {
        return Some(DisabledReason::SelectionCountMismatch {
            selected: objects.len(),
            min: handler.min_selection,
            max: handler.max_selection,
        });
    }
    if total_bytes > handler.max_bytes {
        return Some(DisabledReason::OversizedInput {
            actual_bytes: total_bytes,
            max_bytes: handler.max_bytes,
        });
    }
    if handler.execution_location == ExecutionLocation::RemoteModelEnrichment
        && !grant.remote_enrichment_authorized
    {
        return Some(DisabledReason::RemoteEnrichmentUnauthorized);
    }
    let all_authorized = objects
        .iter()
        .all(|o| grant.authorizes_object(&o.path, handler.required_actions))
        && handler
            .required_scopes
            .iter()
            .all(|s| grant.authorizes_extra_scope(s));
    if !all_authorized {
        return Some(DisabledReason::MissingGrant);
    }
    None
}

fn map_disabled_to_error(reason: DisabledReason) -> LivingObjectError {
    match reason {
        DisabledReason::IncompatibleVersion { .. } => LivingObjectError::IncompatibleSchemaVersion,
        DisabledReason::OversizedInput { .. } => LivingObjectError::OversizedInput,
        DisabledReason::SelectionCountMismatch { .. } => LivingObjectError::SelectionCountMismatch,
        DisabledReason::MissingGrant => LivingObjectError::MissingGrant,
        DisabledReason::RemoteEnrichmentUnauthorized => LivingObjectError::RemoteEnrichmentDenied,
        DisabledReason::MalformedInput => LivingObjectError::MalformedInput,
        DisabledReason::ExtensionMismatch => LivingObjectError::ExtensionMismatchRejected,
        DisabledReason::ProtectedPathExcluded => LivingObjectError::ProtectedPathExcluded,
    }
}
