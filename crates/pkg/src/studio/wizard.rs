// SPDX-License-Identifier: Apache-2.0
//! Project Wizard, Source Editor, `ADR-0002` Permission Preview, and Strictly Scoped
//! Optional AI Assistance Policy for RusticOS Studio (`#286`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::dna::{
    APP_DNA_SCHEMA_VERSION, ActionDecl, ActionParamDecl, ApplicationDna, ConformanceFixtureDecl,
    DataClass, DataPathDecl, DataSchemaDecl, DistributionChannel, EffectClass, FormatDecl,
    QuotaDecl, RequestedPermission, SchemaFieldDecl, UiControlDecl, UpdatePolicy, validate_dna,
};
use crate::format::{validate_pkg_name, validate_pkg_path, validate_pkg_version};
use crate::studio::layout::{
    LayoutWidget, Rect, WindowLayout, render_layout_block, render_layout_ui_file,
};
use crate::studio::{
    CUSTOM_LOGIC_END_MARKER, CUSTOM_LOGIC_START_MARKER, MAX_STUDIO_FILES, MAX_STUDIO_SOURCE_BYTES,
    STUDIO_SCHEMA, StudioError, ToolchainMatrix, is_forbidden_sensitive_path,
    is_valid_studio_ident, is_valid_studio_text, validate_relative_project_path,
};

/// Configuration input consumed by [`StudioWorkspace::create_project`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectTemplateConfig {
    pub app_id: String,
    pub version: String,
    pub display_name: String,
    pub publisher_id: String,
    pub primary_action_id: String,
    pub user_data_subdir: String,
    pub channel: DistributionChannel,
}

impl ProjectTemplateConfig {
    /// Builds a clean, accessible, offline-ready sample project configuration.
    pub fn accessible_sample(app_id: &str, display_name: &str) -> Self {
        Self {
            app_id: app_id.to_string(),
            version: String::from("0.1.0"),
            display_name: display_name.to_string(),
            publisher_id: String::from("rusticos.studio.local"),
            primary_action_id: String::from("process_record"),
            user_data_subdir: format!("/home/user/{app_id}"),
            channel: DistributionChannel::OfflineArchive,
        }
    }
}

/// One advisory `ADR-0002` permission row shown before previewing or exporting an app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionPreviewEntry {
    pub resource: String,
    pub action_mask: String,
    pub reason: String,
    /// DNA permission requests are strictly advisory metadata.
    pub advisory_only: bool,
}

/// Human-readable preview of advisory permissions declared by a [`StudioProject`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionPreview {
    pub app_id: String,
    pub entries: Vec<PermissionPreviewEntry>,
    /// Structural invariant: DNA/Studio preview NEVER grants runtime authority.
    pub grants_runtime_authority: bool,
    /// Structural invariant: runtime execution still requires an explicit `ADR-0002` grant.
    pub requires_explicit_adr0002_grant: bool,
}

/// Explicit inclusive 1-based line range inside one project source file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedFileRange {
    pub file_path: String,
    pub start_line: usize,
    pub end_line: usize,
}

/// Strictly scoped optional AI assistance policy (`ai_enabled: false` by default).
///
/// Even when explicitly enabled, AI reads are limited strictly to selected project file ranges
/// and permanently blocked from `/vault`, credentials, and unselected files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AiAssistScope {
    pub ai_enabled: bool,
    pub network_enabled: bool,
    pub selected_ranges: Vec<SelectedFileRange>,
}

impl Default for AiAssistScope {
    fn default() -> Self {
        Self::disabled()
    }
}

impl AiAssistScope {
    /// Clean Edition default: AI assistance OFF, network OFF, zero selected files.
    pub fn disabled() -> Self {
        Self {
            ai_enabled: false,
            network_enabled: false,
            selected_ranges: Vec::new(),
        }
    }

    /// Creates an opt-in AI assistance scope restricted strictly to `selected_ranges`.
    pub fn scoped(selected_ranges: Vec<SelectedFileRange>) -> Result<Self, StudioError> {
        if selected_ranges.is_empty() {
            return Err(StudioError::AiScopeViolation {
                path: String::new(),
                reason: "AI assistance requires at least one explicitly selected file range",
            });
        }
        for range in &selected_ranges {
            if is_forbidden_sensitive_path(&range.file_path) {
                return Err(StudioError::AiScopeViolation {
                    path: range.file_path.clone(),
                    reason: "vault and sensitive system paths are permanently excluded from AI",
                });
            }
            validate_relative_project_path(&range.file_path).map_err(|_| {
                StudioError::AiScopeViolation {
                    path: range.file_path.clone(),
                    reason: "AI scope paths must be valid project-relative paths",
                }
            })?;
            if range.start_line == 0 || range.end_line < range.start_line {
                return Err(StudioError::AiScopeViolation {
                    path: range.file_path.clone(),
                    reason: "AI selection line range must be 1-based with start_line <= end_line",
                });
            }
        }
        Ok(Self {
            ai_enabled: true,
            network_enabled: false,
            selected_ranges,
        })
    }

    /// Enforces fail-closed read authorization for `(file_path, line)`.
    pub fn authorize_read(&self, file_path: &str, line: usize) -> Result<(), StudioError> {
        if !self.ai_enabled {
            return Err(StudioError::AiDisabled);
        }
        if is_forbidden_sensitive_path(file_path) {
            return Err(StudioError::AiScopeViolation {
                path: file_path.to_string(),
                reason: "vault and sensitive system paths are permanently excluded from AI",
            });
        }
        validate_relative_project_path(file_path).map_err(|_| StudioError::AiScopeViolation {
            path: file_path.to_string(),
            reason: "paths outside the project workspace are forbidden",
        })?;
        let covered = self
            .selected_ranges
            .iter()
            .any(|r| r.file_path == file_path && line >= r.start_line && line <= r.end_line);
        if !covered {
            return Err(StudioError::AiScopeViolation {
                path: file_path.to_string(),
                reason: "requested file or line is outside explicit AI selection",
            });
        }
        Ok(())
    }
}

/// Complete Studio project state combining validated DNA, visual layout, and source files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StudioProject {
    pub schema_version: String,
    pub app_id: String,
    pub display_name: String,
    pub dna: ApplicationDna,
    pub layout: WindowLayout,
    pub source_files: BTreeMap<String, String>,
    pub ai_scope: AiAssistScope,
    pub external_requests: u64,
}

impl StudioProject {
    /// Returns the advisory `ADR-0002` permission preview for this project.
    pub fn permission_preview(&self) -> PermissionPreview {
        let entries = self
            .dna
            .requested_permissions
            .iter()
            .map(|p| PermissionPreviewEntry {
                resource: p.resource.clone(),
                action_mask: p.action_mask.clone(),
                reason: p.reason.clone(),
                advisory_only: true,
            })
            .collect();
        PermissionPreview {
            app_id: self.app_id.clone(),
            entries,
            grants_runtime_authority: false,
            requires_explicit_adr0002_grant: true,
        }
    }

    /// Returns the exact hand-written custom logic block from `src/main.rs`.
    pub fn custom_logic_block(&self) -> Result<&str, StudioError> {
        let main_src = self
            .source_files
            .get("src/main.rs")
            .ok_or_else(|| StudioError::FileNotFound(String::from("src/main.rs")))?;
        extract_custom_logic_block(main_src)
    }
}

/// Clean workspace container holding RusticOS Studio projects and toolchain inventory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StudioWorkspace {
    pub schema_version: String,
    pub projects: BTreeMap<String, StudioProject>,
    pub toolchain: ToolchainMatrix,
}

impl Default for StudioWorkspace {
    fn default() -> Self {
        Self::new()
    }
}

impl StudioWorkspace {
    /// Creates an empty RusticOS Studio workspace with the honest current [`ToolchainMatrix`].
    pub fn new() -> Self {
        Self {
            schema_version: String::from(STUDIO_SCHEMA),
            projects: BTreeMap::new(),
            toolchain: ToolchainMatrix::rustic_os_current(),
        }
    }

    /// Creates a clean accessible sample application project with validated DNA, visual layout,
    /// typed actions, advisory `ADR-0002` permission preview, and hand-written logic markers.
    pub fn create_project(
        &mut self,
        config: ProjectTemplateConfig,
    ) -> Result<&StudioProject, StudioError> {
        validate_pkg_name(&config.app_id).map_err(|_| StudioError::InvalidProjectName)?;
        validate_pkg_version(&config.version)
            .map_err(|_| StudioError::InvalidIdentifier(config.version.clone()))?;
        if !is_valid_studio_text(&config.display_name) {
            return Err(StudioError::InvalidIdentifier(config.display_name));
        }
        if !is_valid_studio_ident(&config.publisher_id) {
            return Err(StudioError::InvalidIdentifier(config.publisher_id));
        }
        if !is_valid_studio_ident(&config.primary_action_id) {
            return Err(StudioError::InvalidIdentifier(config.primary_action_id));
        }
        if is_forbidden_sensitive_path(&config.user_data_subdir)
            || validate_pkg_path(&config.user_data_subdir).is_err()
        {
            return Err(StudioError::InvalidPath(config.user_data_subdir));
        }
        if self.projects.contains_key(&config.app_id) {
            return Err(StudioError::ProjectAlreadyExists(config.app_id));
        }

        let layout = WindowLayout {
            title: config.display_name.clone(),
            width: 640,
            height: 420,
            widgets: vec![
                LayoutWidget {
                    id: String::from("input_record"),
                    role: String::from("textbox"),
                    label: String::from("Record Input"),
                    a11y_label: String::from("Record input text field"),
                    shortcut: Some(String::from("Ctrl+I")),
                    bounds: Rect {
                        x: 24,
                        y: 32,
                        width: 420,
                        height: 36,
                    },
                },
                LayoutWidget {
                    id: String::from("btn_run_action"),
                    role: String::from("button"),
                    label: String::from("Run Action"),
                    a11y_label: format!("Run {}", config.primary_action_id),
                    shortcut: Some(String::from("Ctrl+Enter")),
                    bounds: Rect {
                        x: 460,
                        y: 32,
                        width: 156,
                        height: 36,
                    },
                },
                LayoutWidget {
                    id: String::from("status_banner"),
                    role: String::from("status"),
                    label: String::from("Ready"),
                    a11y_label: String::from("Application status announcement region"),
                    shortcut: None,
                    bounds: Rect {
                        x: 24,
                        y: 92,
                        width: 592,
                        height: 280,
                    },
                },
            ],
        };

        let ui_controls: Vec<UiControlDecl> = layout
            .widgets
            .iter()
            .map(|w| UiControlDecl {
                id: w.id.clone(),
                a11y_label: w.a11y_label.clone(),
                role: w.role.clone(),
                shortcut: w.shortcut.clone(),
            })
            .collect();

        let actions = vec![
            ActionDecl {
                id: config.primary_action_id.clone(),
                schema_version: 1,
                params: vec![
                    ActionParamDecl {
                        name: String::from("input"),
                        param_type: String::from("str"),
                        required: true,
                    },
                    ActionParamDecl {
                        name: String::from("dry_preview"),
                        param_type: String::from("bool"),
                        required: false,
                    },
                ],
                effect_class: EffectClass::LocalWrite,
                human_only: false,
                deprecated: false,
                removed_in: None,
            },
            ActionDecl {
                id: String::from("inspect_status"),
                schema_version: 1,
                params: Vec::new(),
                effect_class: EffectClass::ReadOnly,
                human_only: false,
                deprecated: false,
                removed_in: None,
            },
        ];

        let dna = ApplicationDna {
            schema_version: String::from(APP_DNA_SCHEMA_VERSION),
            id: config.app_id.clone(),
            version: config.version.clone(),
            arch: String::from("x86_64"),
            abi_min: 1,
            abi_max: 3,
            publisher_id: config.publisher_id.clone(),
            channel: config.channel,
            provenance: format!("studio:local/{}@{}", config.app_id, config.version),
            update_policy: UpdatePolicy::Manual,
            ui_controls,
            actions,
            data_schemas: vec![DataSchemaDecl {
                id: String::from("record_v1"),
                version: 1,
                fields: vec![
                    SchemaFieldDecl {
                        name: String::from("input"),
                        field_type: String::from("str"),
                        required: true,
                        default_value: None,
                    },
                    SchemaFieldDecl {
                        name: String::from("processed"),
                        field_type: String::from("bool"),
                        required: true,
                        default_value: Some(String::from("false")),
                    },
                ],
            }],
            formats: vec![FormatDecl {
                id: String::from("plain_text"),
                media_type: String::from("text/plain"),
                version: 1,
                can_import: true,
                can_export: true,
                lossless: true,
            }],
            dependencies: Vec::new(),
            requested_permissions: vec![RequestedPermission {
                resource: config.user_data_subdir.clone(),
                action_mask: String::from("read|write"),
                reason: String::from(
                    "Store and update user records inside the application user-data directory",
                ),
            }],
            quotas: QuotaDecl {
                max_memory_kib: 16_384,
                max_disk_kib: 32_768,
                max_open_files: 32,
                max_cpu_pct: 50,
            },
            data_paths: vec![
                DataPathDecl {
                    path: format!("/apps/{}", config.app_id),
                    class: DataClass::PackageOwned,
                    description: String::from("Package-owned Studio executable and UI assets"),
                },
                DataPathDecl {
                    path: config.user_data_subdir.clone(),
                    class: DataClass::UserData,
                    description: String::from("User-owned records preserved across upgrades"),
                },
                DataPathDecl {
                    path: format!("/var/cache/{}", config.app_id),
                    class: DataClass::Cache,
                    description: String::from("Regenerable local preview cache"),
                },
            ],
            components: Vec::new(),
            conformance_fixtures: vec![ConformanceFixtureDecl {
                id: String::from("sample_primary_action"),
                target_action: config.primary_action_id.clone(),
                input_spec: String::from("input=sample-record"),
                expected_outcome: String::from("writes_disposable_record"),
            }],
        };

        validate_dna(&dna)?;

        let mut source_files = BTreeMap::new();
        source_files.insert(
            String::from("src/main.rs"),
            render_initial_main_source(&config.app_id, &config.primary_action_id, &layout),
        );
        source_files.insert(
            String::from("src/actions.rs"),
            render_initial_actions_source(&config.primary_action_id),
        );
        source_files.insert(String::from("ui/layout.ui"), render_layout_ui_file(&layout));

        let app_id = config.app_id.clone();
        let project = StudioProject {
            schema_version: String::from(STUDIO_SCHEMA),
            app_id: config.app_id,
            display_name: config.display_name,
            dna,
            layout,
            source_files,
            ai_scope: AiAssistScope::disabled(),
            external_requests: 0,
        };
        self.projects.insert(app_id.clone(), project);
        self.projects
            .get(&app_id)
            .ok_or(StudioError::ProjectNotFound(app_id))
    }

    /// Looks up a project immutably by `app_id`.
    pub fn project(&self, app_id: &str) -> Option<&StudioProject> {
        self.projects.get(app_id)
    }

    /// Looks up a project mutably by `app_id`.
    pub fn project_mut(&mut self, app_id: &str) -> Option<&mut StudioProject> {
        self.projects.get_mut(app_id)
    }

    /// Returns the advisory `ADR-0002` permission preview for `app_id`.
    pub fn permission_preview(&self, app_id: &str) -> Result<PermissionPreview, StudioError> {
        let project = self
            .projects
            .get(app_id)
            .ok_or_else(|| StudioError::ProjectNotFound(app_id.to_string()))?;
        Ok(project.permission_preview())
    }

    /// Returns the typed action descriptors declared by `app_id`.
    pub fn action_descriptors(&self, app_id: &str) -> Result<Vec<ActionDecl>, StudioError> {
        let project = self
            .projects
            .get(app_id)
            .ok_or_else(|| StudioError::ProjectNotFound(app_id.to_string()))?;
        Ok(project.dna.actions.clone())
    }

    /// Reads a project source file.
    pub fn read_source(&self, app_id: &str, file_path: &str) -> Result<&str, StudioError> {
        validate_relative_project_path(file_path)?;
        let project = self
            .projects
            .get(app_id)
            .ok_or_else(|| StudioError::ProjectNotFound(app_id.to_string()))?;
        project
            .source_files
            .get(file_path)
            .map(String::as_str)
            .ok_or_else(|| StudioError::FileNotFound(file_path.to_string()))
    }

    /// Writes or replaces a source file inside a Studio project (source editor API).
    pub fn write_source(
        &mut self,
        app_id: &str,
        file_path: &str,
        content: String,
    ) -> Result<(), StudioError> {
        validate_relative_project_path(file_path)?;
        if content.len() > MAX_STUDIO_SOURCE_BYTES {
            return Err(StudioError::FileTooLarge(file_path.to_string()));
        }
        let project = self
            .projects
            .get_mut(app_id)
            .ok_or_else(|| StudioError::ProjectNotFound(app_id.to_string()))?;
        if !project.source_files.contains_key(file_path)
            && project.source_files.len() >= MAX_STUDIO_FILES
        {
            return Err(StudioError::TooManyFiles);
        }
        project.source_files.insert(file_path.to_string(), content);
        Ok(())
    }

    /// Updates the project's optional AI assistance policy.
    pub fn set_ai_scope(&mut self, app_id: &str, scope: AiAssistScope) -> Result<(), StudioError> {
        let project = self
            .projects
            .get_mut(app_id)
            .ok_or_else(|| StudioError::ProjectNotFound(app_id.to_string()))?;
        project.ai_scope = scope;
        Ok(())
    }

    /// Extracts an AI-visible context slice ONLY when `ai_scope` explicitly authorizes every line.
    pub fn request_ai_context_slice(
        &self,
        app_id: &str,
        file_path: &str,
        start_line: usize,
        end_line: usize,
    ) -> Result<String, StudioError> {
        let project = self
            .projects
            .get(app_id)
            .ok_or_else(|| StudioError::ProjectNotFound(app_id.to_string()))?;
        if start_line == 0 || end_line < start_line {
            return Err(StudioError::AiScopeViolation {
                path: file_path.to_string(),
                reason: "invalid 1-based line range",
            });
        }
        for line in start_line..=end_line {
            project.ai_scope.authorize_read(file_path, line)?;
        }
        let src = project
            .source_files
            .get(file_path)
            .ok_or_else(|| StudioError::FileNotFound(file_path.to_string()))?;
        let mut out = String::new();
        for (idx, text) in src.lines().enumerate() {
            let line_no = idx + 1;
            if line_no >= start_line && line_no <= end_line {
                out.push_str(text);
                out.push('\n');
            }
        }
        Ok(out)
    }
}

/// Extracts the exact byte slice guarded between [`CUSTOM_LOGIC_START_MARKER`] and
/// [`CUSTOM_LOGIC_END_MARKER`].
pub fn extract_custom_logic_block(source: &str) -> Result<&str, StudioError> {
    let start_idx = source
        .find(CUSTOM_LOGIC_START_MARKER)
        .ok_or_else(|| StudioError::MissingCustomLogicMarkers(String::from("src/main.rs")))?;
    let after_start = start_idx + CUSTOM_LOGIC_START_MARKER.len();
    let end_rel = source[after_start..]
        .find(CUSTOM_LOGIC_END_MARKER)
        .ok_or_else(|| StudioError::MissingCustomLogicMarkers(String::from("src/main.rs")))?;
    Ok(&source[after_start..after_start + end_rel])
}

fn render_initial_main_source(
    app_id: &str,
    primary_action_id: &str,
    layout: &WindowLayout,
) -> String {
    let layout_block = render_layout_block(layout);
    format!(
        "// RusticOS Studio App: {app_id}\n\
         {layout_block}\n\
         {CUSTOM_LOGIC_START_MARKER}\n\
         fn handle_{primary_action_id}(input: &str) -> str {{\n\
             let trimmed = normalize_record(input);\n\
             emit status(\"processed\");\n\
             return trimmed;\n\
         }}\n\
         {CUSTOM_LOGIC_END_MARKER}\n"
    )
}

fn render_initial_actions_source(primary_action_id: &str) -> String {
    format!(
        "// Typed action bindings for RusticOS Studio\n\
         action {primary_action_id}(input: str, dry_preview: bool) -> local_write;\n\
         action inspect_status() -> read_only;\n"
    )
}
