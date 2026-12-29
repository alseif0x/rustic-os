// SPDX-License-Identifier: Apache-2.0
//! `#298` Declarative Personal App Recipes (`rustic-recipes-v1`) over real `RusticFs<D>` and
//! [`super::records::UserOwnedRecordStore`].
//!
//! Enforces `ADR-0002`, `ADR-0005`, `ADR-0007`, and `ADR-0011`:
//! - Portable declarative [`AppRecipe`] separates reusable app definition from personal records
//!   (`personal_records_omitted == true`, `exported_record_count == 0`).
//! - Resolves ONLY registered native components (`UnregisteredComponentRejected`); NEVER silently
//!   generates, downloads, installs, or executes arbitrary code.
//! - Flags missing capabilities (`MissingCapabilities`), hands unsupported imperative logic cleanly
//!   to the RusticOS Studio boundary (`StudioHandoffRequired`), and requires human permission-diff
//!   review + `ADR-0007` confirmation before activating recipes requesting broader access.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::json::{JsonValue, parse_json, serialize_json};
use rustic_rusticfs::{BlockDevice, RusticFs};

pub use super::recipes_rehearsal::{
    AudioPlayerBinding, AvailabilityStatus, MusicianAvailability, REHEARSAL_PLANNER_RECIPE_ID,
    RehearsalDraft, RehearsalPlannerRuntime, RehearsalSong, rehearsal_planner_template,
};
use super::records::UserOwnedRecordStore;
use super::{
    DataOwnershipError, FieldScope, NewGrantRequest, RECIPE_CONFIRM_ARMING_DELAY_MS,
    RECIPES_SCHEMA_V1, RecordAction, RecordType, SchemaVersion, SpaceId, sha256_hex,
    validate_identifier, validate_space_id,
};

/// Declarative view binding one registered native component to a user-owned record type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipeViewSpec {
    pub view_id: String,
    pub component_type: String,
    pub bound_record_type: RecordType,
    pub bound_fields: Vec<String>,
    pub accessible_label: String,
}

/// Declarative open-schema extension fields declared by an [`AppRecipe`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipeSchemaSpec {
    pub record_type: RecordType,
    pub schema_version: SchemaVersion,
    pub custom_fields: Vec<String>,
}

/// Explicit `ADR-0002` permission request declared by an [`AppRecipe`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipePermissionRequest {
    pub record_type: RecordType,
    pub actions: Vec<RecordAction>,
    pub field_scope: FieldScope,
    pub allow_attachments: bool,
    pub allow_relationships: bool,
    pub sharing_enabled: bool,
    pub invitations_enabled: bool,
}

/// Portable declarative Personal App Recipe (`rustic-recipes-v1`, zero executable code, 0% AI).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppRecipe {
    pub schema: String,
    pub recipe_id: String,
    pub name: String,
    pub version: SchemaVersion,
    pub description: String,
    pub offline_capable: bool,
    pub ai_required: bool,
    pub views: Vec<RecipeViewSpec>,
    pub record_schemas: Vec<RecipeSchemaSpec>,
    pub required_capabilities: Vec<String>,
    pub requested_permissions: Vec<RecipePermissionRequest>,
    pub custom_logic_requests: Vec<String>,
}

/// Portable exported template containing ONLY the app definition — zero personal records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportedRecipeTemplate {
    pub schema: String,
    pub recipe_id: String,
    pub version: SchemaVersion,
    pub template_json: String,
    pub sha256_hex: String,
    pub personal_records_omitted: bool,
    pub exported_record_count: usize,
}

/// Clean handoff package produced when a recipe requests unsupported custom imperative logic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StudioHandoffDescriptor {
    pub recipe_id: String,
    pub unsupported_features: Vec<String>,
    pub handoff_target: String,
    pub guidance: String,
}

/// Permission diff computed prior to activating an imported or upgraded [`AppRecipe`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipePermissionDiff {
    pub recipe_id: String,
    pub added_permissions: Vec<String>,
    pub requires_review: bool,
    pub diff_sha256: String,
}

/// Explicit human approval over an exact [`RecipePermissionDiff`] digest (`ADR-0007`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionDiffApproval {
    pub reviewed_diff_sha256: String,
    pub approved_by_human: bool,
    pub hardware_confirmed: bool,
    pub arming_elapsed_ms: u64,
}

/// Activation receipt recording the scoped client and grants bound to a recipe in one space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipeActivationReceipt {
    pub recipe_id: String,
    pub client_id: String,
    pub space_id: SpaceId,
    pub active_version: SchemaVersion,
    pub granted_ids: Vec<u64>,
    pub permission_diff_reviewed: bool,
}

/// Removal receipt proving recipe removal revokes grants while preserving all personal records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipeRemovalReport {
    pub recipe_id: String,
    pub client_id: String,
    pub space_id: SpaceId,
    pub old_client_revoked: bool,
    pub revoked_grant_count: usize,
    pub personal_records_preserved: usize,
}

/// Allowlist of native declarative components permitted inside [`AppRecipe`] definitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeComponentRegistry {
    registered: BTreeSet<String>,
}

impl NativeComponentRegistry {
    /// Returns the official RusticOS native declarative component allowlist.
    pub fn default_native() -> Self {
        let mut registered = BTreeSet::new();
        for comp in [
            "native.calendar_list",
            "native.event_detail_form",
            "native.song_key_table",
            "native.availability_matrix",
            "native.audio_player_binding",
            "native.note_editor",
            "native.attachment_viewer",
        ] {
            registered.insert(comp.to_string());
        }
        Self { registered }
    }

    pub fn is_registered(&self, component_type: &str) -> bool {
        self.registered.contains(component_type)
    }

    /// Validates a recipe strictly against registered components, available capabilities, and
    /// the Studio handoff boundary (never silently generating or running arbitrary code).
    pub fn validate_recipe(
        &self,
        recipe: &AppRecipe,
        available_capabilities: &BTreeSet<String>,
    ) -> Result<(), DataOwnershipError> {
        if recipe.schema != RECIPES_SCHEMA_V1 {
            return Err(DataOwnershipError::MalformedEncoding("recipe_schema"));
        }
        validate_identifier(&recipe.recipe_id, "recipe_id")?;
        if recipe.version.major == 0 {
            return Err(DataOwnershipError::InvalidSchemaVersion);
        }
        if recipe.views.is_empty() {
            return Err(DataOwnershipError::MalformedEncoding("empty_recipe_views"));
        }
        for view in &recipe.views {
            validate_identifier(&view.view_id, "view_id")?;
            if !self.is_registered(&view.component_type) {
                return Err(DataOwnershipError::UnregisteredComponentRejected {
                    component_type: view.component_type.clone(),
                });
            }
        }
        let missing: Vec<String> = recipe
            .required_capabilities
            .iter()
            .filter(|cap| !available_capabilities.contains(*cap))
            .cloned()
            .collect();
        if !missing.is_empty() {
            return Err(DataOwnershipError::MissingCapabilities { missing });
        }
        if !recipe.custom_logic_requests.is_empty() {
            return Err(DataOwnershipError::StudioHandoffRequired {
                unsupported_features: recipe.custom_logic_requests.clone(),
            });
        }
        for perm in &recipe.requested_permissions {
            perm.field_scope.validate()?;
            if perm.actions.is_empty() {
                return Err(DataOwnershipError::CoarseTierOrGlobalAccessForbidden);
            }
        }
        Ok(())
    }

    /// Produces a structured Studio handoff descriptor for unsupported imperative logic.
    pub fn build_studio_handoff(recipe: &AppRecipe) -> StudioHandoffDescriptor {
        StudioHandoffDescriptor {
            recipe_id: recipe.recipe_id.clone(),
            unsupported_features: recipe.custom_logic_requests.clone(),
            handoff_target: "rustic-studio-native-app-boundary".to_string(),
            guidance: "Declarative recipes never execute arbitrary code; open this recipe in RusticOS Studio to author a signed native Rust package.".to_string(),
        }
    }
}

/// Manages validation, permission-diff review, activation, rollback, and removal of recipes.
#[derive(Clone, Debug)]
pub struct RecipeManager {
    registry: NativeComponentRegistry,
    available_capabilities: BTreeSet<String>,
    active_recipes: BTreeMap<(SpaceId, String), AppRecipe>,
    history: BTreeMap<(SpaceId, String), Vec<AppRecipe>>,
}

impl RecipeManager {
    pub fn new(
        registry: NativeComponentRegistry,
        available_capabilities: BTreeSet<String>,
    ) -> Self {
        Self {
            registry,
            available_capabilities,
            active_recipes: BTreeMap::new(),
            history: BTreeMap::new(),
        }
    }

    /// Standard offline Clean Edition capabilities sufficient for the Rehearsal Planner slice.
    pub fn default_offline_capabilities() -> BTreeSet<String> {
        let mut caps = BTreeSet::new();
        for c in [
            "records.note.read",
            "records.note.create",
            "records.note.update",
            "records.calendar_event.read",
            "records.calendar_event.create",
            "records.calendar_event.update",
            "records.calendar_event.migrate",
            "audio.playback.local",
        ] {
            caps.insert(c.to_string());
        }
        caps
    }

    /// Computes exact newly added permissions between `baseline` and `candidate`.
    pub fn compute_permission_diff(
        baseline: Option<&AppRecipe>,
        candidate: &AppRecipe,
    ) -> RecipePermissionDiff {
        let mut added = Vec::new();
        let base_caps: BTreeSet<&str> = baseline
            .map(|b| b.required_capabilities.iter().map(String::as_str).collect())
            .unwrap_or_default();
        for cap in &candidate.required_capabilities {
            if !base_caps.contains(cap.as_str()) {
                added.push(format!("capability:{cap}"));
            }
        }
        for req in &candidate.requested_permissions {
            let base_match = baseline.and_then(|b| {
                b.requested_permissions
                    .iter()
                    .find(|p| p.record_type == req.record_type)
            });
            match base_match {
                None => {
                    let acts: Vec<&str> = req.actions.iter().map(|a| a.as_str()).collect();
                    added.push(format!(
                        "record:{}:actions={}",
                        req.record_type.slug(),
                        acts.join(",")
                    ));
                    if req.allow_attachments {
                        added.push(format!("record:{}:attachments", req.record_type.slug()));
                    }
                    if req.allow_relationships {
                        added.push(format!("record:{}:relationships", req.record_type.slug()));
                    }
                    if req.sharing_enabled {
                        added.push(format!("record:{}:sharing_enabled", req.record_type.slug()));
                    }
                    if req.invitations_enabled {
                        added.push(format!(
                            "record:{}:invitations_enabled",
                            req.record_type.slug()
                        ));
                    }
                }
                Some(base) => {
                    for act in &req.actions {
                        if !base.actions.contains(act) {
                            added.push(format!(
                                "record:{}:action:{}",
                                req.record_type.slug(),
                                act.as_str()
                            ));
                        }
                    }
                    if req.field_scope.is_broader_than(&base.field_scope) {
                        added.push(format!(
                            "record:{}:broader_field_scope",
                            req.record_type.slug()
                        ));
                    }
                    if req.allow_attachments && !base.allow_attachments {
                        added.push(format!("record:{}:attachments", req.record_type.slug()));
                    }
                    if req.allow_relationships && !base.allow_relationships {
                        added.push(format!("record:{}:relationships", req.record_type.slug()));
                    }
                    if req.sharing_enabled && !base.sharing_enabled {
                        added.push(format!("record:{}:sharing_enabled", req.record_type.slug()));
                    }
                    if req.invitations_enabled && !base.invitations_enabled {
                        added.push(format!(
                            "record:{}:invitations_enabled",
                            req.record_type.slug()
                        ));
                    }
                }
            }
        }
        added.sort();
        added.dedup();
        let diff_sha256 = sha256_hex(added.join("\n").as_bytes());
        RecipePermissionDiff {
            recipe_id: candidate.recipe_id.clone(),
            requires_review: !added.is_empty(),
            added_permissions: added,
            diff_sha256,
        }
    }

    pub fn client_id_for(recipe_id: &str, space_id: SpaceId) -> String {
        format!("{recipe_id}.s{}", space_id.raw())
    }

    pub fn active_recipe(&self, space_id: SpaceId, recipe_id: &str) -> Option<&AppRecipe> {
        self.active_recipes.get(&(space_id, recipe_id.to_string()))
    }

    /// Validates and activates `recipe` in `space_id`, requiring explicit human review + `ADR-0007`
    /// hardware confirmation whenever permissions expand over the prior baseline.
    #[allow(clippy::too_many_arguments)]
    pub fn activate_recipe<D: BlockDevice>(
        &mut self,
        store: &mut UserOwnedRecordStore,
        fs: &mut RusticFs<D>,
        space_id: SpaceId,
        recipe: AppRecipe,
        approval: Option<&PermissionDiffApproval>,
        ttl_ticks: u64,
        now_tick: u64,
    ) -> Result<RecipeActivationReceipt, DataOwnershipError> {
        validate_space_id(space_id)?;
        self.registry
            .validate_recipe(&recipe, &self.available_capabilities)?;

        let key = (space_id, recipe.recipe_id.clone());
        let prior = self.active_recipes.get(&key);
        let diff = Self::compute_permission_diff(prior, &recipe);
        let mut reviewed = false;
        if diff.requires_review {
            let Some(appr) = approval else {
                return Err(DataOwnershipError::PermissionDiffReviewRequired {
                    added_permissions: diff.added_permissions,
                });
            };
            if !appr.approved_by_human || appr.reviewed_diff_sha256 != diff.diff_sha256 {
                return Err(DataOwnershipError::PermissionDiffReviewRequired {
                    added_permissions: diff.added_permissions,
                });
            }
            if !appr.hardware_confirmed || appr.arming_elapsed_ms < RECIPE_CONFIRM_ARMING_DELAY_MS {
                return Err(DataOwnershipError::HardwareConfirmationRequired);
            }
            reviewed = true;
        }

        let client_id = Self::client_id_for(&recipe.recipe_id, space_id);
        if prior.is_some() {
            store.revoke_client(&client_id, space_id);
        }

        let mut granted_ids = Vec::new();
        for perm in &recipe.requested_permissions {
            let grant = store.issue_grant(
                NewGrantRequest {
                    client_id: client_id.clone(),
                    space_id,
                    record_types: vec![perm.record_type],
                    actions: perm.actions.clone(),
                    field_scope: perm.field_scope.clone(),
                    allow_attachments: perm.allow_attachments,
                    allow_relationships: perm.allow_relationships,
                    ttl_ticks,
                },
                now_tick,
            )?;
            granted_ids.push(grant.grant_id);
        }

        let exported = export_recipe_template(&recipe)?;
        store.write_private_app_setting(
            fs,
            space_id,
            &client_id,
            "active_recipe",
            &exported.template_json,
            now_tick,
        )?;

        if let Some(old) = self.active_recipes.insert(key.clone(), recipe.clone()) {
            self.history.entry(key).or_default().push(old);
        }

        Ok(RecipeActivationReceipt {
            recipe_id: recipe.recipe_id,
            client_id,
            space_id,
            active_version: recipe.version,
            granted_ids,
            permission_diff_reviewed: reviewed,
        })
    }

    /// Rolls a recipe back to its previous active version while preserving all personal records.
    pub fn rollback_recipe<D: BlockDevice>(
        &mut self,
        store: &mut UserOwnedRecordStore,
        fs: &mut RusticFs<D>,
        space_id: SpaceId,
        recipe_id: &str,
        ttl_ticks: u64,
        now_tick: u64,
    ) -> Result<AppRecipe, DataOwnershipError> {
        let key = (space_id, recipe_id.to_string());
        let prev = self
            .history
            .get_mut(&key)
            .and_then(Vec::pop)
            .ok_or_else(|| DataOwnershipError::RecipeNotFound {
                recipe_id: recipe_id.to_string(),
            })?;
        let client_id = Self::client_id_for(recipe_id, space_id);
        store.revoke_client(&client_id, space_id);
        for perm in &prev.requested_permissions {
            store.issue_grant(
                NewGrantRequest {
                    client_id: client_id.clone(),
                    space_id,
                    record_types: vec![perm.record_type],
                    actions: perm.actions.clone(),
                    field_scope: perm.field_scope.clone(),
                    allow_attachments: perm.allow_attachments,
                    allow_relationships: perm.allow_relationships,
                    ttl_ticks,
                },
                now_tick,
            )?;
        }
        let exported = export_recipe_template(&prev)?;
        store.write_private_app_setting(
            fs,
            space_id,
            &client_id,
            "active_recipe",
            &exported.template_json,
            now_tick,
        )?;
        self.active_recipes.insert(key, prev.clone());
        Ok(prev)
    }

    /// Cleanly removes an active recipe and revokes its grants while keeping 100% of personal records.
    pub fn remove_recipe<D: BlockDevice>(
        &mut self,
        store: &mut UserOwnedRecordStore,
        fs: &mut RusticFs<D>,
        space_id: SpaceId,
        recipe_id: &str,
        now_tick: u64,
    ) -> Result<RecipeRemovalReport, DataOwnershipError> {
        let key = (space_id, recipe_id.to_string());
        if self.active_recipes.remove(&key).is_none() {
            return Err(DataOwnershipError::RecipeNotFound {
                recipe_id: recipe_id.to_string(),
            });
        }
        self.history.remove(&key);
        let client_id = Self::client_id_for(recipe_id, space_id);
        let uninstall = store.uninstall_app(fs, space_id, &client_id, true, true, now_tick)?;
        Ok(RecipeRemovalReport {
            recipe_id: recipe_id.to_string(),
            client_id,
            space_id,
            old_client_revoked: uninstall.old_client_revoked,
            revoked_grant_count: uninstall.revoked_grant_count,
            personal_records_preserved: uninstall.personal_records_preserved,
        })
    }
}

/// Exports a portable JSON template of `recipe` omitting ALL personal records by default.
pub fn export_recipe_template(
    recipe: &AppRecipe,
) -> Result<ExportedRecipeTemplate, DataOwnershipError> {
    let views = recipe
        .views
        .iter()
        .map(|v| {
            JsonValue::Object(vec![
                ("view_id".to_string(), JsonValue::Str(v.view_id.clone())),
                (
                    "component_type".to_string(),
                    JsonValue::Str(v.component_type.clone()),
                ),
                (
                    "bound_record_type".to_string(),
                    JsonValue::Str(v.bound_record_type.slug().to_string()),
                ),
                (
                    "bound_fields".to_string(),
                    JsonValue::Array(v.bound_fields.iter().cloned().map(JsonValue::Str).collect()),
                ),
                (
                    "accessible_label".to_string(),
                    JsonValue::Str(v.accessible_label.clone()),
                ),
            ])
        })
        .collect();
    let schemas = recipe
        .record_schemas
        .iter()
        .map(|s| {
            JsonValue::Object(vec![
                (
                    "record_type".to_string(),
                    JsonValue::Str(s.record_type.slug().to_string()),
                ),
                (
                    "schema_version".to_string(),
                    JsonValue::Str(s.schema_version.to_version_string()),
                ),
                (
                    "custom_fields".to_string(),
                    JsonValue::Array(
                        s.custom_fields
                            .iter()
                            .cloned()
                            .map(JsonValue::Str)
                            .collect(),
                    ),
                ),
            ])
        })
        .collect();
    let perms = recipe
        .requested_permissions
        .iter()
        .map(|p| {
            let scope_val = match &p.field_scope {
                FieldScope::AllFields => JsonValue::Str("all_fields".to_string()),
                FieldScope::AllowedFields(fs) => {
                    JsonValue::Array(fs.iter().cloned().map(JsonValue::Str).collect())
                }
            };
            JsonValue::Object(vec![
                (
                    "record_type".to_string(),
                    JsonValue::Str(p.record_type.slug().to_string()),
                ),
                (
                    "actions".to_string(),
                    JsonValue::Array(
                        p.actions
                            .iter()
                            .map(|a| JsonValue::Str(a.as_str().to_string()))
                            .collect(),
                    ),
                ),
                ("field_scope".to_string(), scope_val),
                (
                    "allow_attachments".to_string(),
                    JsonValue::Bool(p.allow_attachments),
                ),
                (
                    "allow_relationships".to_string(),
                    JsonValue::Bool(p.allow_relationships),
                ),
                (
                    "sharing_enabled".to_string(),
                    JsonValue::Bool(p.sharing_enabled),
                ),
                (
                    "invitations_enabled".to_string(),
                    JsonValue::Bool(p.invitations_enabled),
                ),
            ])
        })
        .collect();
    let doc = JsonValue::Object(vec![
        ("schema".to_string(), JsonValue::Str(recipe.schema.clone())),
        (
            "recipe_id".to_string(),
            JsonValue::Str(recipe.recipe_id.clone()),
        ),
        ("name".to_string(), JsonValue::Str(recipe.name.clone())),
        (
            "version".to_string(),
            JsonValue::Str(recipe.version.to_version_string()),
        ),
        (
            "description".to_string(),
            JsonValue::Str(recipe.description.clone()),
        ),
        (
            "offline_capable".to_string(),
            JsonValue::Bool(recipe.offline_capable),
        ),
        (
            "ai_required".to_string(),
            JsonValue::Bool(recipe.ai_required),
        ),
        (
            "personal_records_included".to_string(),
            JsonValue::Bool(false),
        ),
        ("views".to_string(), JsonValue::Array(views)),
        ("record_schemas".to_string(), JsonValue::Array(schemas)),
        (
            "required_capabilities".to_string(),
            JsonValue::Array(
                recipe
                    .required_capabilities
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        ),
        ("requested_permissions".to_string(), JsonValue::Array(perms)),
        (
            "custom_logic_requests".to_string(),
            JsonValue::Array(
                recipe
                    .custom_logic_requests
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        ),
    ]);
    let template_json = serialize_json(&doc);
    let digest = sha256_hex(template_json.as_bytes());
    Ok(ExportedRecipeTemplate {
        schema: RECIPES_SCHEMA_V1.to_string(),
        recipe_id: recipe.recipe_id.clone(),
        version: recipe.version,
        template_json,
        sha256_hex: digest,
        personal_records_omitted: true,
        exported_record_count: 0,
    })
}

/// Parses an exported JSON recipe template back into an [`AppRecipe`] offline.
pub fn import_recipe_template(raw_json: &str) -> Result<AppRecipe, DataOwnershipError> {
    let val =
        parse_json(raw_json).map_err(|_| DataOwnershipError::MalformedEncoding("recipe_json"))?;
    let req_str = |obj: &JsonValue, k: &str| -> Result<String, DataOwnershipError> {
        obj.get(k)
            .and_then(JsonValue::as_str)
            .map(ToString::to_string)
            .ok_or(DataOwnershipError::MalformedEncoding("recipe_string"))
    };
    let req_bool = |obj: &JsonValue, k: &str| -> Result<bool, DataOwnershipError> {
        obj.get(k)
            .and_then(JsonValue::as_bool)
            .ok_or(DataOwnershipError::MalformedEncoding("recipe_bool"))
    };
    let str_vec = |obj: &JsonValue, k: &str| -> Result<Vec<String>, DataOwnershipError> {
        obj.get(k)
            .and_then(JsonValue::as_array)
            .ok_or(DataOwnershipError::MalformedEncoding("recipe_array"))?
            .iter()
            .map(|v| {
                v.as_str()
                    .map(ToString::to_string)
                    .ok_or(DataOwnershipError::MalformedEncoding("recipe_array_str"))
            })
            .collect()
    };

    let mut views = Vec::new();
    for item in val
        .get("views")
        .and_then(JsonValue::as_array)
        .ok_or(DataOwnershipError::MalformedEncoding("views"))?
    {
        views.push(RecipeViewSpec {
            view_id: req_str(item, "view_id")?,
            component_type: req_str(item, "component_type")?,
            bound_record_type: RecordType::from_slug(&req_str(item, "bound_record_type")?)?,
            bound_fields: str_vec(item, "bound_fields")?,
            accessible_label: req_str(item, "accessible_label")?,
        });
    }

    let mut record_schemas = Vec::new();
    for item in val
        .get("record_schemas")
        .and_then(JsonValue::as_array)
        .ok_or(DataOwnershipError::MalformedEncoding("record_schemas"))?
    {
        record_schemas.push(RecipeSchemaSpec {
            record_type: RecordType::from_slug(&req_str(item, "record_type")?)?,
            schema_version: SchemaVersion::parse_version_string(&req_str(item, "schema_version")?)?,
            custom_fields: str_vec(item, "custom_fields")?,
        });
    }

    let mut requested_permissions = Vec::new();
    for item in val
        .get("requested_permissions")
        .and_then(JsonValue::as_array)
        .ok_or(DataOwnershipError::MalformedEncoding(
            "requested_permissions",
        ))?
    {
        let mut actions = Vec::new();
        for a in str_vec(item, "actions")? {
            actions.push(RecordAction::from_str_checked(&a)?);
        }
        let field_scope = match item.get("field_scope") {
            Some(JsonValue::Str(s)) if s == "all_fields" => FieldScope::AllFields,
            Some(JsonValue::Array(arr)) => {
                let fields = arr
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(ToString::to_string)
                            .ok_or(DataOwnershipError::MalformedEncoding("field_scope"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                FieldScope::AllowedFields(fields)
            }
            _ => return Err(DataOwnershipError::MalformedEncoding("field_scope")),
        };
        requested_permissions.push(RecipePermissionRequest {
            record_type: RecordType::from_slug(&req_str(item, "record_type")?)?,
            actions,
            field_scope,
            allow_attachments: req_bool(item, "allow_attachments")?,
            allow_relationships: req_bool(item, "allow_relationships")?,
            sharing_enabled: req_bool(item, "sharing_enabled")?,
            invitations_enabled: req_bool(item, "invitations_enabled")?,
        });
    }

    Ok(AppRecipe {
        schema: req_str(&val, "schema")?,
        recipe_id: req_str(&val, "recipe_id")?,
        name: req_str(&val, "name")?,
        version: SchemaVersion::parse_version_string(&req_str(&val, "version")?)?,
        description: req_str(&val, "description")?,
        offline_capable: req_bool(&val, "offline_capable")?,
        ai_required: req_bool(&val, "ai_required")?,
        views,
        record_schemas,
        required_capabilities: str_vec(&val, "required_capabilities")?,
        requested_permissions,
        custom_logic_requests: str_vec(&val, "custom_logic_requests")?,
    })
}
