// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` Ed25519-signed atomic package format (`RUSTPKG1` + `RUSTPKG2`),
//! authoritative Application DNA (`rustic-app-dna-v1`), and CoW snapshot package manager
//! with dependency-refcount GC for RusticOS.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod boot_ab;
pub mod dna;
pub mod error;
pub mod format;
pub mod manager;
pub mod repo;
pub mod runtimes;
pub mod slots;
pub mod studio;
pub mod v2;

pub use boot_ab::{BOOT_AB_MAGIC, BOOT_AB_META_PATH, BootSlotMeta, DEFAULT_MAX_BOOT_ATTEMPTS};
pub use dna::{
    APP_DNA_SCHEMA_VERSION, ActionDecl, ActionParamDecl, ApplicationDna, ComponentDecl,
    ConformanceFixtureDecl, DataClass, DataPathDecl, DataSchemaDecl, DependencySpec,
    DistributionChannel, DnaValidationError, EffectClass, FormatDecl, MAX_DNA_BYTES, MAX_DNA_ITEMS,
    MAX_DNA_TEXT_LEN, MigrationLoss, MigrationPreview, NoteDocument, QuotaDecl,
    RequestedPermission, SchemaFieldDecl, UiControlDecl, UpdatePolicy, UpgradeCompatibility,
    UpgradeReport, compare_versions, decode_dna, decode_dna_bytes, encode_dna,
    generate_action_discovery, generate_regression_tests, generate_upgrade_report,
    generate_user_help, migrate_note_document, notes_app_dna_v1, notes_app_dna_v2,
    notes_cli_client_dna, preview_document_migration, validate_dna,
};
pub use error::PkgError;
pub use format::{
    MAGIC, MAX_FILE_BYTES, MAX_FILES, MAX_NAME_LEN, MAX_PATH_LEN, MAX_VERSION_LEN, Package,
    PkgFile, VERSION, validate_pkg_name, validate_pkg_path, validate_pkg_version,
};
pub use manager::{
    InstallReceipt, PackageInspection, PkgFs, PkgManager, RECEIPT_DIR, RemoveReceipt,
    UpgradeDiffPreview,
};
pub use repo::{MAX_REPO_ENTRIES, REPO_MAGIC, RepoEntry, RepoIndex};
pub use runtimes::{
    AbiSpec, AppIsolationProfile, AppLaunchReceipt, AppRuntimeRequirement, AppRuntimeSandbox, Arch,
    CompatibilityEvidenceKind, DownloadPreview, EndOfSupportPolicy, EvidenceSeparationReport,
    GcReport, HostRuntimeEnv, HostUpgradeReport, InstalledAppState, MAX_APP_USER_FILES,
    MAX_RUNTIME_DEPS, MAX_RUNTIME_ID_LEN, MigrationRollbackReport, ObsoleteRestrictions,
    OfflineExportPath, OfflineExportReceipt, PermissionMask, PinPolicy, ResolutionError,
    ResolvedRuntime, RuntimeDep, RuntimeError, RuntimeManifest, RuntimeMetricsReport,
    RuntimeProvenance, RuntimeResolver, RuntimeStore, RuntimeVersion, SandboxBuildInput,
    ServicingStatus, StoreSnapshot, StoredRuntime, UnavailableDiagnosis, UnavailableReason,
    VERSIONED_RUNTIMES_SCHEMA, VersionRange, classify_catalog_evidence,
    export_raw_user_data_offline, launcher_recognition_establishes_compat,
};
pub use slots::{BASELINE_VERSION, SLOTS_META_PATH, SlotId, SystemSlots};
pub use studio::{
    ActionInvocation, AiAssistScope, BuildArtifact, BuildDiagnostic, BuildOptions, BuildOutput,
    CUSTOM_LOGIC_END_MARKER, CUSTOM_LOGIC_START_MARKER, CallerContext, DisposableSandboxData,
    ExportReport, HOST_ASSISTED_PROVES_SELF_HOSTING, LAYOUT_END_MARKER, LAYOUT_START_MARKER,
    LayoutWidget, MAX_STUDIO_DIAGNOSTICS, MAX_STUDIO_FILES, MAX_STUDIO_SOURCE_BYTES,
    MAX_STUDIO_TEXT_LEN, MAX_STUDIO_WIDGETS, PermissionPreview, PermissionPreviewEntry,
    PreviewRunReport, ProjectTemplateConfig, Rect, ReproducibilityComparison, STUDIO_SCHEMA,
    SelectedFileRange, SelfHostingMilestone, SelfHostingStage, StudioError, StudioProject,
    StudioWorkspace, ToolchainAvailability, ToolchainComponent, ToolchainMatrix, VisualEditReport,
    VisualLayoutEditor, WindowLayout, compare_offline_vs_ai_exports, compile_project,
    export_signed_rpkg_v2, extract_custom_logic_block, run_isolated_preview,
};
pub use v2::{
    ActivationPlan, AnyPackage, FileClass, HostActivationContext, MAGIC_V2, MAX_SOURCE_ID_LEN,
    PackageV2, PermissionDiff, PkgFileV2, VERSION_V2, package_v2_targets_ai, validate_activation,
};
