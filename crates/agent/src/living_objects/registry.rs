// SPDX-License-Identifier: Apache-2.0
//! Authenticated Living Object handler registry, collision-safe preference policy, and
//! package upgrade/removal cache invalidation (`#263`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{ActionMask, is_valid_service_name, normalize_workspace_path};

use crate::continuum_privacy::is_hard_excluded_path;
use crate::intent::is_coarse_tier_token;

use super::detect::ContentType;
use super::{
    EffectClass, ExecutionLocation, LIVING_OBJECTS_MAX_SCHEMA_VERSION,
    LIVING_OBJECTS_MIN_SCHEMA_VERSION, LivingObjectError, MAX_HANDLER_TEXT_LEN,
    MAX_REGISTERED_HANDLERS, ObjectMetaTag,
};

/// Authenticated descriptor for one living-object action handler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectHandlerDesc {
    pub handler_id: String,
    pub package_id: String,
    pub package_version: String,
    pub publisher_id: String,
    pub action_id: String,
    pub label: String,
    pub schema_version: u32,
    pub supported_types: Vec<ContentType>,
    pub min_selection: usize,
    pub max_selection: usize,
    pub max_bytes: usize,
    pub required_actions: ActionMask,
    pub required_scopes: Vec<String>,
    pub effect_class: EffectClass,
    pub execution_location: ExecutionLocation,
    pub confirmation_required: bool,
    pub preview_template: String,
}

impl ObjectHandlerDesc {
    /// Human-readable authenticated provider identity displayed in the keyboard picker.
    pub fn provider_identity(&self) -> String {
        format!(
            "{} ({}@{})",
            self.publisher_id, self.package_id, self.package_version
        )
    }

    pub(super) fn supports_all_types(&self, objects: &[ObjectMetaTag]) -> bool {
        !objects.is_empty()
            && objects
                .iter()
                .all(|obj| self.supported_types.contains(&obj.content_type))
    }

    pub(super) fn is_schema_compatible(&self) -> bool {
        (LIVING_OBJECTS_MIN_SCHEMA_VERSION..=LIVING_OBJECTS_MAX_SCHEMA_VERSION)
            .contains(&self.schema_version)
    }
}

/// Collision status for handlers competing on the same `(ContentType, action_id)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CollisionResolution {
    Unique,
    PinnedPreference {
        preferred_handler_id: String,
        competing_handler_ids: Vec<String>,
    },
    ExplicitChoiceRequired {
        competing_handler_ids: Vec<String>,
    },
}

/// Explicit user preference table for competing handlers; never silently overwritten.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PreferredHandlerPolicy {
    pinned: BTreeMap<(ContentType, String), String>,
}

impl PreferredHandlerPolicy {
    pub fn new() -> Self {
        Self {
            pinned: BTreeMap::new(),
        }
    }

    /// Explicitly pins `handler_id` as preferred for `(content_type, action_id)`.
    pub fn pin_preferred(
        &mut self,
        content_type: ContentType,
        action_id: impl Into<String>,
        handler_id: impl Into<String>,
    ) {
        self.pinned
            .insert((content_type, action_id.into()), handler_id.into());
    }

    /// Looks up the explicitly pinned preferred handler ID, if any.
    pub fn preferred_for(&self, content_type: ContentType, action_id: &str) -> Option<&str> {
        self.pinned
            .get(&(content_type, String::from(action_id)))
            .map(String::as_str)
    }

    /// Removes any pins pointing to a removed handler ID and returns how many were cleared.
    pub fn clear_for_handlers(&mut self, removed_ids: &[String]) -> usize {
        let before = self.pinned.len();
        self.pinned
            .retain(|_, pinned_id| !removed_ids.iter().any(|r| r == pinned_id));
        before.saturating_sub(self.pinned.len())
    }
}

/// Result of invalidating handlers when a package upgrades or is removed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheInvalidationReport {
    pub package_id: String,
    pub new_version: Option<String>,
    pub removed_handlers: usize,
    pub invalidated_cache_entries: usize,
    pub cleared_preferences: usize,
    pub new_catalog_generation: u64,
}

/// Authenticated Living Object handler catalog with explicit collision preferences and cache generation.
#[derive(Clone, Debug)]
pub struct LivingObjectRegistry {
    pub(super) handlers: Vec<ObjectHandlerDesc>,
    preferences: PreferredHandlerPolicy,
    catalog_generation: u64,
    discovery_cache: BTreeMap<String, Vec<String>>,
}

impl Default for LivingObjectRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl LivingObjectRegistry {
    pub fn new() -> Self {
        Self {
            handlers: Vec::new(),
            preferences: PreferredHandlerPolicy::new(),
            catalog_generation: 1,
            discovery_cache: BTreeMap::new(),
        }
    }

    /// Creates a registry pre-populated with authenticated first-party deterministic local handlers.
    pub fn with_builtin_handlers() -> Self {
        let mut reg = Self::new();
        let builtins = [
            ObjectHandlerDesc {
                handler_id: String::from("org.rusticos.invoices/extract"),
                package_id: String::from("rustic-invoices"),
                package_version: String::from("1.0.0"),
                publisher_id: String::from("pub:rusticos-core"),
                action_id: String::from("extract_invoice"),
                label: String::from("Extract Invoice Totals & Citations"),
                schema_version: 1,
                supported_types: vec![ContentType::InvoiceFixture],
                min_selection: 1,
                max_selection: 1,
                max_bytes: 256 * 1024,
                required_actions: ActionMask::READ,
                required_scopes: Vec::new(),
                effect_class: EffectClass::ReadOnly,
                execution_location: ExecutionLocation::LocalDeterministic,
                confirmation_required: false,
                preview_template: String::from("Parse exact minor-unit invoice totals locally"),
            },
            ObjectHandlerDesc {
                handler_id: String::from("org.rusticos.invoices/compare"),
                package_id: String::from("rustic-invoices"),
                package_version: String::from("1.0.0"),
                publisher_id: String::from("pub:rusticos-core"),
                action_id: String::from("compare_invoices"),
                label: String::from("Compare Two Invoices Offline"),
                schema_version: 1,
                supported_types: vec![ContentType::InvoiceFixture],
                min_selection: 2,
                max_selection: 2,
                max_bytes: 512 * 1024,
                required_actions: ActionMask::READ,
                required_scopes: Vec::new(),
                effect_class: EffectClass::ReadOnly,
                execution_location: ExecutionLocation::LocalDeterministic,
                confirmation_required: false,
                preview_template: String::from(
                    "Compare two selected invoices offline with exact citations",
                ),
            },
            ObjectHandlerDesc {
                handler_id: String::from("org.rusticos.invoices/dedup"),
                package_id: String::from("rustic-invoices"),
                package_version: String::from("1.0.0"),
                publisher_id: String::from("pub:rusticos-core"),
                action_id: String::from("detect_duplicate_invoices"),
                label: String::from("Detect Duplicate Invoices"),
                schema_version: 1,
                supported_types: vec![ContentType::InvoiceFixture],
                min_selection: 2,
                max_selection: 16,
                max_bytes: 1024 * 1024,
                required_actions: ActionMask::READ,
                required_scopes: Vec::new(),
                effect_class: EffectClass::ReadOnly,
                execution_location: ExecutionLocation::LocalDeterministic,
                confirmation_required: false,
                preview_template: String::from("Detect duplicate invoice numbers/amounts locally"),
            },
            ObjectHandlerDesc {
                handler_id: String::from("org.rusticos.accounting/post_reminder"),
                package_id: String::from("rustic-accounting"),
                package_version: String::from("1.0.0"),
                publisher_id: String::from("pub:rusticos-core"),
                action_id: String::from("set_payment_reminder"),
                label: String::from("Schedule Payment Reminder"),
                schema_version: 1,
                supported_types: vec![ContentType::InvoiceFixture],
                min_selection: 1,
                max_selection: 2,
                max_bytes: 256 * 1024,
                required_actions: ActionMask::READ | ActionMask::WRITE,
                required_scopes: Vec::new(),
                effect_class: EffectClass::AccountingWrite,
                execution_location: ExecutionLocation::LocalDeterministic,
                confirmation_required: true,
                preview_template: String::from(
                    "Stage payment reminder (requires explicit confirmation)",
                ),
            },
            ObjectHandlerDesc {
                handler_id: String::from("org.rusticos.docs/inspect_meta"),
                package_id: String::from("rustic-docs"),
                package_version: String::from("1.0.0"),
                publisher_id: String::from("pub:rusticos-core"),
                action_id: String::from("inspect_document_metadata"),
                label: String::from("Inspect Document Structure"),
                schema_version: 1,
                supported_types: vec![
                    ContentType::Pdf,
                    ContentType::Json,
                    ContentType::Csv,
                    ContentType::Markdown,
                    ContentType::PlainText,
                    ContentType::Html,
                ],
                min_selection: 1,
                max_selection: 8,
                max_bytes: 2 * 1024 * 1024,
                required_actions: ActionMask::READ,
                required_scopes: Vec::new(),
                effect_class: EffectClass::ReadOnly,
                execution_location: ExecutionLocation::LocalDeterministic,
                confirmation_required: false,
                preview_template: String::from("Inspect document metadata locally"),
            },
        ];
        for h in builtins {
            let _ = reg.register_handler(h);
        }
        reg
    }

    pub fn catalog_generation(&self) -> u64 {
        self.catalog_generation
    }

    pub fn handler_count(&self) -> usize {
        self.handlers.len()
    }

    pub fn cached_query_count(&self) -> usize {
        self.discovery_cache.len()
    }

    pub fn preferences(&self) -> &PreferredHandlerPolicy {
        &self.preferences
    }

    pub fn get_handler(&self, handler_id: &str) -> Option<&ObjectHandlerDesc> {
        self.handlers.iter().find(|h| h.handler_id == handler_id)
    }

    /// Explicitly pins `handler_id` as the user's preferred handler for `(content_type, action_id)`.
    pub fn set_preferred_handler(
        &mut self,
        content_type: ContentType,
        action_id: &str,
        handler_id: &str,
    ) -> Result<(), LivingObjectError> {
        let found = self.handlers.iter().any(|h| {
            h.handler_id == handler_id
                && h.action_id == action_id
                && h.supported_types.contains(&content_type)
        });
        if !found {
            return Err(LivingObjectError::HandlerNotFound);
        }
        self.preferences
            .pin_preferred(content_type, action_id, handler_id);
        self.discovery_cache.clear();
        self.catalog_generation = self.catalog_generation.saturating_add(1);
        Ok(())
    }

    /// Registers an authenticated [`ObjectHandlerDesc`] fail-closed.
    ///
    /// Never silently replaces an existing [`PreferredHandlerPolicy`] pin when a second
    /// competing handler registers for the same `(ContentType, action_id)`.
    pub fn register_handler(&mut self, desc: ObjectHandlerDesc) -> Result<(), LivingObjectError> {
        if self.handlers.len() >= MAX_REGISTERED_HANDLERS {
            return Err(LivingObjectError::RegistryFull);
        }
        validate_handler_desc(&desc)?;
        if self
            .handlers
            .iter()
            .any(|h| h.handler_id == desc.handler_id)
        {
            return Err(LivingObjectError::DuplicateHandlerId);
        }
        self.handlers.push(desc);
        self.discovery_cache.clear();
        self.catalog_generation = self.catalog_generation.saturating_add(1);
        Ok(())
    }

    /// Invalidates cached discovery metadata and stale handlers when `package_id` is upgraded
    /// (`new_version = Some("2.0.0")`) or removed (`new_version = None`).
    pub fn invalidate_package_handlers(
        &mut self,
        package_id: &str,
        new_version: Option<&str>,
    ) -> CacheInvalidationReport {
        let mut removed_ids = Vec::new();
        self.handlers.retain(|h| {
            if h.package_id != package_id {
                return true;
            }
            let keep = new_version.is_some_and(|v| h.package_version == v);
            if !keep {
                removed_ids.push(h.handler_id.clone());
            }
            keep
        });
        let invalidated_cache_entries = self.discovery_cache.len();
        self.discovery_cache.clear();
        let cleared_preferences = self.preferences.clear_for_handlers(&removed_ids);
        self.catalog_generation = self.catalog_generation.saturating_add(1);
        CacheInvalidationReport {
            package_id: String::from(package_id),
            new_version: new_version.map(String::from),
            removed_handlers: removed_ids.len(),
            invalidated_cache_entries,
            cleared_preferences,
            new_catalog_generation: self.catalog_generation,
        }
    }

    pub(super) fn resolve_collision(
        &self,
        content_type: ContentType,
        action_id: &str,
    ) -> CollisionResolution {
        let mut competing: Vec<String> = self
            .handlers
            .iter()
            .filter(|h| h.action_id == action_id && h.supported_types.contains(&content_type))
            .map(|h| h.handler_id.clone())
            .collect();
        competing.sort();
        if competing.len() <= 1 {
            return CollisionResolution::Unique;
        }
        if let Some(pinned) = self.preferences.preferred_for(content_type, action_id)
            && competing.iter().any(|id| id == pinned)
        {
            return CollisionResolution::PinnedPreference {
                preferred_handler_id: String::from(pinned),
                competing_handler_ids: competing,
            };
        }
        CollisionResolution::ExplicitChoiceRequired {
            competing_handler_ids: competing,
        }
    }

    pub(super) fn record_cache_key(&mut self, objects: &[ObjectMetaTag], matched_ids: &[String]) {
        if self.discovery_cache.len() >= 128 {
            self.discovery_cache.clear();
        }
        let mut key = format!("gen={}:n={}:", self.catalog_generation, objects.len());
        for obj in objects {
            key.push_str(obj.content_type.as_mime());
            key.push(';');
        }
        self.discovery_cache.insert(key, matched_ids.to_vec());
    }
}

fn validate_handler_desc(desc: &ObjectHandlerDesc) -> Result<(), LivingObjectError> {
    if !valid_text(&desc.handler_id)
        || !valid_text(&desc.package_id)
        || !valid_text(&desc.package_version)
        || !valid_text(&desc.publisher_id)
        || !valid_text(&desc.action_id)
        || !valid_text(&desc.label)
        || desc.supported_types.is_empty()
        || desc.schema_version == 0
        || desc.min_selection == 0
        || desc.min_selection > desc.max_selection
        || desc.max_bytes == 0
        || desc.required_actions.is_empty()
    {
        return Err(LivingObjectError::InvalidHandlerDescriptor);
    }
    if desc.effect_class.requires_mandatory_confirmation() && !desc.confirmation_required {
        return Err(LivingObjectError::ConfirmationMandatoryForAccountingWrite);
    }
    let remote_effect = desc.effect_class == EffectClass::RemoteEnrichment;
    let remote_loc = desc.execution_location == ExecutionLocation::RemoteModelEnrichment;
    if remote_effect != remote_loc {
        return Err(LivingObjectError::ExecutionLocationMismatch);
    }
    for scope in &desc.required_scopes {
        if is_coarse_tier_token(scope) {
            return Err(LivingObjectError::ForbiddenScopeOrCoarseTier);
        }
        if let Some(svc) = scope.strip_prefix("service:") {
            if !is_valid_service_name(svc) {
                return Err(LivingObjectError::ForbiddenScopeOrCoarseTier);
            }
        } else {
            let norm = normalize_workspace_path(scope)
                .map_err(|_| LivingObjectError::ForbiddenScopeOrCoarseTier)?;
            if norm == "/" || is_hard_excluded_path(&norm).is_some() {
                return Err(LivingObjectError::ForbiddenScopeOrCoarseTier);
            }
        }
    }
    Ok(())
}

fn valid_text(s: &str) -> bool {
    let trimmed = s.trim();
    !trimmed.is_empty()
        && trimmed.len() <= MAX_HANDLER_TEXT_LEN
        && !trimmed.chars().any(char::is_control)
}
