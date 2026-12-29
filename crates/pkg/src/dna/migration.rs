// SPDX-License-Identifier: Apache-2.0
//! Versioned document migration preview and built-in Notes App v1 -> v2 + CLI client fixtures.
//!
//! Demonstrates optional fields, removed actions, incompatible formats, unknown-field
//! preservation, and explicit loss reporting before applying any migration.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::dna::{
    APP_DNA_SCHEMA_VERSION, ActionDecl, ActionParamDecl, ApplicationDna, ComponentDecl,
    ConformanceFixtureDecl, DataClass, DataPathDecl, DataSchemaDecl, DependencySpec,
    DistributionChannel, EffectClass, FormatDecl, QuotaDecl, RequestedPermission, SchemaFieldDecl,
    UiControlDecl, UpdatePolicy,
};
use crate::error::PkgError;

/// Versioned Notes document demonstrating optional v2 fields, legacy v1 fields, and
/// lossless preservation of unrecognized extension fields across upgrades.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteDocument {
    pub schema_id: String,
    pub schema_version: u32,
    pub format_id: String,
    pub id: String,
    pub title: String,
    pub body: String,
    /// Optional v2 tag list (absent in v1; defaulted on v1 -> v2 migration).
    pub tags: Option<Vec<String>>,
    /// Optional v2 pinned flag (absent in v1; defaulted on v1 -> v2 migration).
    pub pinned: Option<bool>,
    /// Legacy v1 highlight color field removed from the v2 native schema.
    pub legacy_color: Option<String>,
    /// Unrecognized extension fields preserved across schema versions.
    pub unknown_fields: BTreeMap<String, String>,
}

/// Explicit loss or conversion warning reported before a migration is applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationLoss {
    pub field_or_format: String,
    pub reason: String,
    pub preserved_in_unknown: bool,
}

/// Read-only preview of migrating a [`NoteDocument`] against a target [`ApplicationDna`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationPreview {
    pub from_version: u32,
    pub to_version: u32,
    pub compatible: bool,
    pub incompatible_reason: Option<String>,
    pub defaulted_fields: Vec<String>,
    pub preserved_unknown_fields: Vec<String>,
    pub losses: Vec<MigrationLoss>,
    pub requires_user_confirmation: bool,
}

/// Previews migrating `doc` against `target_dna` without mutating `doc`.
pub fn preview_document_migration(
    doc: &NoteDocument,
    target_dna: &ApplicationDna,
) -> MigrationPreview {
    let preserved_unknown_fields: Vec<String> = doc.unknown_fields.keys().cloned().collect();
    let Some(target_schema) = target_dna
        .data_schemas
        .iter()
        .find(|s| s.id == doc.schema_id)
    else {
        return MigrationPreview {
            from_version: doc.schema_version,
            to_version: 0,
            compatible: false,
            incompatible_reason: Some(format!(
                "target DNA '{}' does not declare schema '{}'",
                target_dna.id, doc.schema_id
            )),
            defaulted_fields: Vec::new(),
            preserved_unknown_fields,
            losses: vec![MigrationLoss {
                field_or_format: doc.schema_id.clone(),
                reason: String::from("document schema is unsupported by target application"),
                preserved_in_unknown: false,
            }],
            requires_user_confirmation: true,
        };
    };

    let format_supported = target_dna
        .formats
        .iter()
        .any(|f| f.id == doc.format_id && f.can_import);
    if !format_supported {
        return MigrationPreview {
            from_version: doc.schema_version,
            to_version: target_schema.version,
            compatible: false,
            incompatible_reason: Some(format!(
                "format '{}' is not supported for import by '{}' v{}",
                doc.format_id, target_dna.id, target_dna.version
            )),
            defaulted_fields: Vec::new(),
            preserved_unknown_fields,
            losses: vec![MigrationLoss {
                field_or_format: doc.format_id.clone(),
                reason: String::from(
                    "document format removed or incompatible; export to a supported format before upgrading",
                ),
                preserved_in_unknown: false,
            }],
            requires_user_confirmation: true,
        };
    }

    let mut defaulted_fields = Vec::new();
    let mut losses = Vec::new();
    let mut compatible = true;
    let mut incompatible_reason = None;

    if doc.schema_version > target_schema.version {
        compatible = false;
        incompatible_reason = Some(format!(
            "downgrade from schema v{} to v{} is not lossless",
            doc.schema_version, target_schema.version
        ));
        losses.push(MigrationLoss {
            field_or_format: format!("{}@v{}", doc.schema_id, doc.schema_version),
            reason: String::from("target schema version is older than document version"),
            preserved_in_unknown: false,
        });
    } else if doc.schema_version < target_schema.version {
        if target_schema.fields.iter().any(|f| f.name == "tags") && doc.tags.is_none() {
            defaulted_fields.push(String::from("tags=[]"));
        }
        if target_schema.fields.iter().any(|f| f.name == "pinned") && doc.pinned.is_none() {
            defaulted_fields.push(String::from("pinned=false"));
        }
        let target_has_legacy_color = target_schema
            .fields
            .iter()
            .any(|f| f.name == "legacy_color");
        if !target_has_legacy_color && doc.legacy_color.is_some() {
            losses.push(MigrationLoss {
                field_or_format: String::from("legacy_color"),
                reason: String::from(
                    "v1 field 'legacy_color' removed in v2; value preserved under unknown_fields['v1.legacy_color']",
                ),
                preserved_in_unknown: true,
            });
        }
    }

    let requires_user_confirmation = !compatible || !losses.is_empty();
    MigrationPreview {
        from_version: doc.schema_version,
        to_version: target_schema.version,
        compatible,
        incompatible_reason,
        defaulted_fields,
        preserved_unknown_fields,
        losses,
        requires_user_confirmation,
    }
}

/// Applies a validated migration of `doc` to `target_dna`.
///
/// Refuses incompatible formats/downgrades, refuses lossy migrations unless `allow_lossy` is
/// explicitly acknowledged, populates optional v2 defaults, and preserves all unknown fields.
pub fn migrate_note_document(
    doc: &NoteDocument,
    target_dna: &ApplicationDna,
    allow_lossy: bool,
) -> Result<(NoteDocument, MigrationPreview), PkgError> {
    let preview = preview_document_migration(doc, target_dna);
    if !preview.compatible {
        return Err(PkgError::InvalidFormat);
    }
    if !preview.losses.is_empty() && !allow_lossy {
        return Err(PkgError::InvalidDna);
    }

    let mut migrated = doc.clone();
    migrated.schema_version = preview.to_version;
    if preview.to_version >= 2 {
        if migrated.tags.is_none() {
            migrated.tags = Some(Vec::new());
        }
        if migrated.pinned.is_none() {
            migrated.pinned = Some(false);
        }
        if let Some(color) = migrated.legacy_color.take() {
            migrated
                .unknown_fields
                .insert(String::from("v1.legacy_color"), color);
        }
    }
    Ok((migrated, preview))
}

/// Built-in Notes App v1 [`ApplicationDna`] fixture.
pub fn notes_app_dna_v1() -> ApplicationDna {
    ApplicationDna {
        schema_version: String::from(APP_DNA_SCHEMA_VERSION),
        id: String::from("notes-app"),
        version: String::from("1.0.0"),
        arch: String::from("x86_64"),
        abi_min: 1,
        abi_max: 2,
        publisher_id: String::from("rusticos.firstparty"),
        channel: DistributionChannel::Store,
        provenance: String::from("git:rustic-os/apps/notes@v1.0.0"),
        update_policy: UpdatePolicy::Manual,
        ui_controls: vec![
            UiControlDecl {
                id: String::from("btn.export_legacy"),
                a11y_label: String::from("Export note as legacy RTF"),
                role: String::from("button"),
                shortcut: Some(String::from("Ctrl+Shift+E")),
            },
            UiControlDecl {
                id: String::from("btn.new_note"),
                a11y_label: String::from("Create a new note"),
                role: String::from("button"),
                shortcut: Some(String::from("Ctrl+N")),
            },
            UiControlDecl {
                id: String::from("btn.save_note"),
                a11y_label: String::from("Save current note"),
                role: String::from("button"),
                shortcut: Some(String::from("Ctrl+S")),
            },
            UiControlDecl {
                id: String::from("editor.note_body"),
                a11y_label: String::from("Note body text editor"),
                role: String::from("textbox"),
                shortcut: None,
            },
            UiControlDecl {
                id: String::from("input.note_title"),
                a11y_label: String::from("Note title input"),
                role: String::from("textbox"),
                shortcut: None,
            },
        ],
        actions: vec![
            ActionDecl {
                id: String::from("notes.create"),
                schema_version: 1,
                params: vec![
                    ActionParamDecl {
                        name: String::from("title"),
                        param_type: String::from("str"),
                        required: true,
                    },
                    ActionParamDecl {
                        name: String::from("body"),
                        param_type: String::from("str"),
                        required: true,
                    },
                ],
                effect_class: EffectClass::LocalWrite,
                human_only: false,
                deprecated: false,
                removed_in: None,
            },
            ActionDecl {
                id: String::from("notes.delete"),
                schema_version: 1,
                params: vec![ActionParamDecl {
                    name: String::from("note_id"),
                    param_type: String::from("str"),
                    required: true,
                }],
                effect_class: EffectClass::Destructive,
                human_only: true,
                deprecated: false,
                removed_in: None,
            },
            ActionDecl {
                id: String::from("notes.export_legacy_rtf"),
                schema_version: 1,
                params: vec![
                    ActionParamDecl {
                        name: String::from("note_id"),
                        param_type: String::from("str"),
                        required: true,
                    },
                    ActionParamDecl {
                        name: String::from("dest"),
                        param_type: String::from("str"),
                        required: true,
                    },
                ],
                effect_class: EffectClass::LocalWrite,
                human_only: false,
                deprecated: true,
                removed_in: Some(String::from("2.0.0")),
            },
            ActionDecl {
                id: String::from("notes.read"),
                schema_version: 1,
                params: vec![ActionParamDecl {
                    name: String::from("note_id"),
                    param_type: String::from("str"),
                    required: true,
                }],
                effect_class: EffectClass::ReadOnly,
                human_only: false,
                deprecated: false,
                removed_in: None,
            },
            ActionDecl {
                id: String::from("notes.save"),
                schema_version: 1,
                params: vec![
                    ActionParamDecl {
                        name: String::from("note_id"),
                        param_type: String::from("str"),
                        required: true,
                    },
                    ActionParamDecl {
                        name: String::from("body"),
                        param_type: String::from("str"),
                        required: true,
                    },
                ],
                effect_class: EffectClass::LocalWrite,
                human_only: false,
                deprecated: false,
                removed_in: None,
            },
        ],
        data_schemas: vec![DataSchemaDecl {
            id: String::from("note_document"),
            version: 1,
            fields: vec![
                SchemaFieldDecl {
                    name: String::from("id"),
                    field_type: String::from("str"),
                    required: true,
                    default_value: None,
                },
                SchemaFieldDecl {
                    name: String::from("title"),
                    field_type: String::from("str"),
                    required: true,
                    default_value: None,
                },
                SchemaFieldDecl {
                    name: String::from("body"),
                    field_type: String::from("str"),
                    required: true,
                    default_value: None,
                },
                SchemaFieldDecl {
                    name: String::from("legacy_color"),
                    field_type: String::from("str"),
                    required: false,
                    default_value: None,
                },
            ],
        }],
        formats: vec![
            FormatDecl {
                id: String::from("notes-md-v1"),
                media_type: String::from("text/markdown"),
                version: 1,
                can_import: true,
                can_export: true,
                lossless: true,
            },
            FormatDecl {
                id: String::from("notes-rtf-v1"),
                media_type: String::from("application/rtf"),
                version: 1,
                can_import: true,
                can_export: true,
                lossless: false,
            },
        ],
        dependencies: vec![DependencySpec {
            name: String::from("rustic-text-core"),
            min_version: String::from("1.0.0"),
            max_version: Some(String::from("2.0.0")),
        }],
        requested_permissions: vec![
            RequestedPermission {
                resource: String::from("/home/user/notes"),
                action_mask: String::from("read|write|create"),
                reason: String::from("Store and edit user notes"),
            },
            RequestedPermission {
                resource: String::from("service:ui"),
                action_mask: String::from("read|write"),
                reason: String::from("Render notes editor window"),
            },
        ],
        quotas: QuotaDecl {
            max_memory_kib: 16_384,
            max_disk_kib: 65_536,
            max_open_files: 64,
            max_cpu_pct: 25,
        },
        data_paths: vec![
            DataPathDecl {
                path: String::from("/apps/notes-app"),
                class: DataClass::PackageOwned,
                description: String::from("Notes executable and static assets"),
            },
            DataPathDecl {
                path: String::from("/var/cache/notes-app"),
                class: DataClass::Cache,
                description: String::from("Regenerable full-text search index cache"),
            },
            DataPathDecl {
                path: String::from("/home/user/notes"),
                class: DataClass::UserData,
                description: String::from("User-authored notes preserved across removal"),
            },
        ],
        components: vec![ComponentDecl {
            id: String::from("comp.markdown_editor"),
            version: String::from("1.0.0"),
            interface: String::from("ui.text.v1"),
        }],
        conformance_fixtures: vec![
            ConformanceFixtureDecl {
                id: String::from("fix.create_note"),
                target_action: String::from("notes.create"),
                input_spec: String::from("title=Welcome,body=Hello"),
                expected_outcome: String::from("ok:note_created"),
            },
            ConformanceFixtureDecl {
                id: String::from("fix.delete_human_only"),
                target_action: String::from("notes.delete"),
                input_spec: String::from("note_id=n1"),
                expected_outcome: String::from("requires_human_confirmation"),
            },
        ],
    }
}

/// Built-in Notes App v2 [`ApplicationDna`] fixture showing optional fields, removed legacy
/// RTF action/format, permission expansion, and upgraded schema version.
pub fn notes_app_dna_v2() -> ApplicationDna {
    ApplicationDna {
        schema_version: String::from(APP_DNA_SCHEMA_VERSION),
        id: String::from("notes-app"),
        version: String::from("2.0.0"),
        arch: String::from("x86_64"),
        abi_min: 1,
        abi_max: 3,
        publisher_id: String::from("rusticos.firstparty"),
        channel: DistributionChannel::Store,
        provenance: String::from("git:rustic-os/apps/notes@v2.0.0"),
        update_policy: UpdatePolicy::Notify,
        ui_controls: vec![
            UiControlDecl {
                id: String::from("btn.new_note"),
                a11y_label: String::from("Create a new note"),
                role: String::from("button"),
                shortcut: Some(String::from("Ctrl+N")),
            },
            UiControlDecl {
                id: String::from("btn.save_note"),
                a11y_label: String::from("Save current note"),
                role: String::from("button"),
                shortcut: Some(String::from("Ctrl+S")),
            },
            UiControlDecl {
                id: String::from("editor.note_body"),
                a11y_label: String::from("Note body text editor"),
                role: String::from("textbox"),
                shortcut: None,
            },
            UiControlDecl {
                id: String::from("input.note_tags"),
                a11y_label: String::from("Note tags input"),
                role: String::from("textbox"),
                shortcut: Some(String::from("Ctrl+T")),
            },
            UiControlDecl {
                id: String::from("input.note_title"),
                a11y_label: String::from("Note title input"),
                role: String::from("textbox"),
                shortcut: None,
            },
        ],
        actions: vec![
            ActionDecl {
                id: String::from("notes.create"),
                schema_version: 2,
                params: vec![
                    ActionParamDecl {
                        name: String::from("title"),
                        param_type: String::from("str"),
                        required: true,
                    },
                    ActionParamDecl {
                        name: String::from("body"),
                        param_type: String::from("str"),
                        required: true,
                    },
                    ActionParamDecl {
                        name: String::from("tags"),
                        param_type: String::from("str_list"),
                        required: false,
                    },
                ],
                effect_class: EffectClass::LocalWrite,
                human_only: false,
                deprecated: false,
                removed_in: None,
            },
            ActionDecl {
                id: String::from("notes.delete"),
                schema_version: 1,
                params: vec![ActionParamDecl {
                    name: String::from("note_id"),
                    param_type: String::from("str"),
                    required: true,
                }],
                effect_class: EffectClass::Destructive,
                human_only: true,
                deprecated: false,
                removed_in: None,
            },
            ActionDecl {
                id: String::from("notes.export_markdown"),
                schema_version: 1,
                params: vec![
                    ActionParamDecl {
                        name: String::from("note_id"),
                        param_type: String::from("str"),
                        required: true,
                    },
                    ActionParamDecl {
                        name: String::from("dest"),
                        param_type: String::from("str"),
                        required: true,
                    },
                ],
                effect_class: EffectClass::LocalWrite,
                human_only: false,
                deprecated: false,
                removed_in: None,
            },
            ActionDecl {
                id: String::from("notes.read"),
                schema_version: 1,
                params: vec![ActionParamDecl {
                    name: String::from("note_id"),
                    param_type: String::from("str"),
                    required: true,
                }],
                effect_class: EffectClass::ReadOnly,
                human_only: false,
                deprecated: false,
                removed_in: None,
            },
            ActionDecl {
                id: String::from("notes.save"),
                schema_version: 2,
                params: vec![
                    ActionParamDecl {
                        name: String::from("note_id"),
                        param_type: String::from("str"),
                        required: true,
                    },
                    ActionParamDecl {
                        name: String::from("body"),
                        param_type: String::from("str"),
                        required: true,
                    },
                    ActionParamDecl {
                        name: String::from("tags"),
                        param_type: String::from("str_list"),
                        required: false,
                    },
                ],
                effect_class: EffectClass::LocalWrite,
                human_only: false,
                deprecated: false,
                removed_in: None,
            },
        ],
        data_schemas: vec![DataSchemaDecl {
            id: String::from("note_document"),
            version: 2,
            fields: vec![
                SchemaFieldDecl {
                    name: String::from("id"),
                    field_type: String::from("str"),
                    required: true,
                    default_value: None,
                },
                SchemaFieldDecl {
                    name: String::from("title"),
                    field_type: String::from("str"),
                    required: true,
                    default_value: None,
                },
                SchemaFieldDecl {
                    name: String::from("body"),
                    field_type: String::from("str"),
                    required: true,
                    default_value: None,
                },
                SchemaFieldDecl {
                    name: String::from("tags"),
                    field_type: String::from("str_list"),
                    required: false,
                    default_value: Some(String::new()),
                },
                SchemaFieldDecl {
                    name: String::from("pinned"),
                    field_type: String::from("bool"),
                    required: false,
                    default_value: Some(String::from("false")),
                },
            ],
        }],
        formats: vec![
            FormatDecl {
                id: String::from("notes-md-v1"),
                media_type: String::from("text/markdown"),
                version: 1,
                can_import: true,
                can_export: true,
                lossless: true,
            },
            FormatDecl {
                id: String::from("notes-md-v2"),
                media_type: String::from("text/markdown"),
                version: 2,
                can_import: true,
                can_export: true,
                lossless: true,
            },
        ],
        dependencies: vec![DependencySpec {
            name: String::from("rustic-text-core"),
            min_version: String::from("1.0.0"),
            max_version: Some(String::from("2.0.0")),
        }],
        requested_permissions: vec![
            RequestedPermission {
                resource: String::from("/home/user/exports"),
                action_mask: String::from("write|create"),
                reason: String::from("Export markdown bundles"),
            },
            RequestedPermission {
                resource: String::from("/home/user/notes"),
                action_mask: String::from("read|write|create"),
                reason: String::from("Store and edit user notes"),
            },
            RequestedPermission {
                resource: String::from("service:ui"),
                action_mask: String::from("read|write"),
                reason: String::from("Render notes editor window"),
            },
        ],
        quotas: QuotaDecl {
            max_memory_kib: 24_576,
            max_disk_kib: 65_536,
            max_open_files: 64,
            max_cpu_pct: 25,
        },
        data_paths: vec![
            DataPathDecl {
                path: String::from("/apps/notes-app"),
                class: DataClass::PackageOwned,
                description: String::from("Notes v2 executable and static assets"),
            },
            DataPathDecl {
                path: String::from("/var/cache/notes-app"),
                class: DataClass::Cache,
                description: String::from("Regenerable full-text search index cache"),
            },
            DataPathDecl {
                path: String::from("/home/user/notes"),
                class: DataClass::UserData,
                description: String::from("User-authored notes preserved across removal"),
            },
        ],
        components: vec![ComponentDecl {
            id: String::from("comp.markdown_editor"),
            version: String::from("2.0.0"),
            interface: String::from("ui.text.v2"),
        }],
        conformance_fixtures: vec![
            ConformanceFixtureDecl {
                id: String::from("fix.create_note_v2"),
                target_action: String::from("notes.create"),
                input_spec: String::from("title=Welcome,body=Hello,tags=work"),
                expected_outcome: String::from("ok:note_created"),
            },
            ConformanceFixtureDecl {
                id: String::from("fix.export_md"),
                target_action: String::from("notes.export_markdown"),
                input_spec: String::from("note_id=n1,dest=/home/user/exports/n1.md"),
                expected_outcome: String::from("ok:exported"),
            },
        ],
    }
}

/// Second client descriptor (`notes-cli`) sharing the `note_document` schema and `notes-md-v1`
/// format while depending on `notes-app` for dependency-refcount validation.
pub fn notes_cli_client_dna() -> ApplicationDna {
    ApplicationDna {
        schema_version: String::from(APP_DNA_SCHEMA_VERSION),
        id: String::from("notes-cli"),
        version: String::from("1.0.0"),
        arch: String::from("x86_64"),
        abi_min: 1,
        abi_max: 3,
        publisher_id: String::from("rusticos.firstparty"),
        channel: DistributionChannel::Store,
        provenance: String::from("git:rustic-os/apps/notes-cli@v1.0.0"),
        update_policy: UpdatePolicy::Manual,
        ui_controls: vec![UiControlDecl {
            id: String::from("cli.notes_prompt"),
            a11y_label: String::from("Notes CLI command input"),
            role: String::from("terminal"),
            shortcut: None,
        }],
        actions: vec![
            ActionDecl {
                id: String::from("notes_cli.list"),
                schema_version: 1,
                params: Vec::new(),
                effect_class: EffectClass::ReadOnly,
                human_only: false,
                deprecated: false,
                removed_in: None,
            },
            ActionDecl {
                id: String::from("notes_cli.summarize"),
                schema_version: 1,
                params: vec![ActionParamDecl {
                    name: String::from("note_id"),
                    param_type: String::from("str"),
                    required: true,
                }],
                effect_class: EffectClass::ReadOnly,
                human_only: false,
                deprecated: false,
                removed_in: None,
            },
        ],
        data_schemas: vec![DataSchemaDecl {
            id: String::from("note_document"),
            version: 2,
            fields: vec![
                SchemaFieldDecl {
                    name: String::from("id"),
                    field_type: String::from("str"),
                    required: true,
                    default_value: None,
                },
                SchemaFieldDecl {
                    name: String::from("title"),
                    field_type: String::from("str"),
                    required: true,
                    default_value: None,
                },
                SchemaFieldDecl {
                    name: String::from("body"),
                    field_type: String::from("str"),
                    required: true,
                    default_value: None,
                },
            ],
        }],
        formats: vec![FormatDecl {
            id: String::from("notes-md-v1"),
            media_type: String::from("text/markdown"),
            version: 1,
            can_import: true,
            can_export: false,
            lossless: true,
        }],
        dependencies: vec![DependencySpec {
            name: String::from("notes-app"),
            min_version: String::from("1.0.0"),
            max_version: Some(String::from("2.9.9")),
        }],
        requested_permissions: vec![RequestedPermission {
            resource: String::from("/home/user/notes"),
            action_mask: String::from("read"),
            reason: String::from("Read user notes from CLI"),
        }],
        quotas: QuotaDecl {
            max_memory_kib: 4_096,
            max_disk_kib: 8_192,
            max_open_files: 16,
            max_cpu_pct: 10,
        },
        data_paths: vec![
            DataPathDecl {
                path: String::from("/apps/notes-cli"),
                class: DataClass::PackageOwned,
                description: String::from("Notes CLI companion binary"),
            },
            DataPathDecl {
                path: String::from("/home/user/notes"),
                class: DataClass::UserData,
                description: String::from("Shared user notes directory"),
            },
        ],
        components: Vec::new(),
        conformance_fixtures: vec![ConformanceFixtureDecl {
            id: String::from("fix.cli_list"),
            target_action: String::from("notes_cli.list"),
            input_spec: String::from("none"),
            expected_outcome: String::from("ok:listed"),
        }],
    }
}
