// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` RusticOS Studio (`rustic-studio-v1`, `#286`):
//! - Honest toolchain & self-hosting progression inventory ([`ToolchainMatrix`],
//!   [`SelfHostingStage`], [`ToolchainAvailability`]) distinguishing native guest tools,
//!   cross-compiled artifacts, hosted build steps, and missing dependencies
//!   (`HOST_ASSISTED_PROVES_SELF_HOSTING == false`).
//! - Minimal accessible project wizard, source editor, `ADR-0002` advisory permission
//!   preview, and strictly scoped optional AI assistance policy ([`StudioWorkspace`],
//!   [`AiAssistScope`]).
//! - Visual layout editor ([`VisualLayoutEditor`]) preserving hand-written custom source
//!   logic byte-for-byte while validating accessible metadata and geometry.
//! - Deterministic compiler with structured `(file, line, column)` [`BuildDiagnostic`]s,
//!   isolated disposable preview runner ([`run_isolated_preview`]) enforcing concrete
//!   caller authorization without touching live OS state, and Ed25519-signed `RUSTPKG2`
//!   export verified through `rustic-pkg`'s shared validator.

pub mod builder;
pub mod layout;
pub mod wizard;

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::dna::DnaValidationError;
use crate::error::PkgError;

pub use builder::{
    ActionInvocation, BuildArtifact, BuildDiagnostic, BuildOptions, BuildOutput, CallerContext,
    DisposableSandboxData, ExportReport, PreviewRunReport, ReproducibilityComparison,
    compare_offline_vs_ai_exports, compile_project, export_signed_rpkg_v2, run_isolated_preview,
};
pub use layout::{LayoutWidget, Rect, VisualEditReport, VisualLayoutEditor, WindowLayout};
pub use wizard::{
    AiAssistScope, PermissionPreview, PermissionPreviewEntry, ProjectTemplateConfig,
    SelectedFileRange, StudioProject, StudioWorkspace, extract_custom_logic_block,
};

/// Canonical schema version identifier for RusticOS Studio workspaces, matrices, and exports.
pub const STUDIO_SCHEMA: &str = "rustic-studio-v1";

/// Host-assisted or cross-compiled builds NEVER prove native self-hosting.
pub const HOST_ASSISTED_PROVES_SELF_HOSTING: bool = false;

/// Start delimiter guarding hand-written custom source logic preserved across visual edits.
pub const CUSTOM_LOGIC_START_MARKER: &str = "// RUSTIC-STUDIO:CUSTOM-LOGIC-START";

/// End delimiter guarding hand-written custom source logic preserved across visual edits.
pub const CUSTOM_LOGIC_END_MARKER: &str = "// RUSTIC-STUDIO:CUSTOM-LOGIC-END";

/// Start delimiter for the Studio-managed visual layout block inside `src/main.rs`.
pub const LAYOUT_START_MARKER: &str = "// RUSTIC-STUDIO:LAYOUT-START";

/// End delimiter for the Studio-managed visual layout block inside `src/main.rs`.
pub const LAYOUT_END_MARKER: &str = "// RUSTIC-STUDIO:LAYOUT-END";

/// Maximum number of source files allowed inside a single [`StudioProject`].
pub const MAX_STUDIO_FILES: usize = 64;

/// Maximum UTF-8 byte length allowed for a single Studio source file (128 KiB).
pub const MAX_STUDIO_SOURCE_BYTES: usize = 128 * 1024;

/// Maximum number of widgets permitted inside a [`WindowLayout`].
pub const MAX_STUDIO_WIDGETS: usize = 64;

/// Maximum number of compiler diagnostics emitted in one [`BuildOutput`].
pub const MAX_STUDIO_DIAGNOSTICS: usize = 64;

/// Maximum UTF-8 byte length for Studio identifiers, titles, and notes.
pub const MAX_STUDIO_TEXT_LEN: usize = 256;

/// Fail-closed error taxonomy for RusticOS Studio operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StudioError {
    InvalidProjectName,
    ProjectAlreadyExists(String),
    ProjectNotFound(String),
    InvalidIdentifier(String),
    InvalidPath(String),
    FileNotFound(String),
    FileTooLarge(String),
    TooManyFiles,
    TooManyWidgets,
    WidgetNotFound(String),
    DuplicateWidgetId(String),
    InvalidGeometry(&'static str),
    BlankAccessibilityLabel(String),
    MissingLayoutMarkers(String),
    MissingCustomLogicMarkers(String),
    CustomLogicCorrupted,
    AiDisabled,
    AiScopeViolation {
        path: String,
        reason: &'static str,
    },
    BuildFailed {
        diagnostic_count: usize,
    },
    ArtifactMismatch,
    ActionNotFound(String),
    InvalidActionInput(String),
    UnauthorizedCaller {
        caller_id: String,
        action_id: String,
    },
    InvalidToolchainMatrix(&'static str),
    DnaValidation(DnaValidationError),
    Package(PkgError),
}

impl From<DnaValidationError> for StudioError {
    fn from(err: DnaValidationError) -> Self {
        Self::DnaValidation(err)
    }
}

impl From<PkgError> for StudioError {
    fn from(err: PkgError) -> Self {
        Self::Package(err)
    }
}

impl fmt::Display for StudioError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProjectName => f.write_str("invalid Studio project identifier"),
            Self::ProjectAlreadyExists(id) => write!(f, "Studio project '{id}' already exists"),
            Self::ProjectNotFound(id) => write!(f, "Studio project '{id}' not found"),
            Self::InvalidIdentifier(id) => write!(f, "invalid Studio identifier: '{id}'"),
            Self::InvalidPath(p) => write!(f, "invalid or forbidden Studio path: '{p}'"),
            Self::FileNotFound(p) => write!(f, "Studio source file not found: '{p}'"),
            Self::FileTooLarge(p) => write!(f, "Studio source file exceeds size limit: '{p}'"),
            Self::TooManyFiles => f.write_str("Studio project exceeds maximum file count"),
            Self::TooManyWidgets => f.write_str("window layout exceeds maximum widget count"),
            Self::WidgetNotFound(id) => write!(f, "layout widget '{id}' not found"),
            Self::DuplicateWidgetId(id) => write!(f, "duplicate layout widget id '{id}'"),
            Self::InvalidGeometry(reason) => write!(f, "invalid layout geometry: {reason}"),
            Self::BlankAccessibilityLabel(id) => {
                write!(f, "widget '{id}' has missing or blank accessibility label")
            }
            Self::MissingLayoutMarkers(file) => {
                write!(f, "Studio layout markers missing or malformed in '{file}'")
            }
            Self::MissingCustomLogicMarkers(file) => {
                write!(
                    f,
                    "custom logic preservation markers missing or malformed in '{file}'"
                )
            }
            Self::CustomLogicCorrupted => {
                f.write_str("visual layout edit failed byte-exact custom logic preservation check")
            }
            Self::AiDisabled => f.write_str("AI assistance is disabled for this Studio project"),
            Self::AiScopeViolation { path, reason } => {
                write!(f, "AI assistance scope violation for '{path}': {reason}")
            }
            Self::BuildFailed { diagnostic_count } => {
                write!(
                    f,
                    "Studio build failed with {diagnostic_count} diagnostic(s)"
                )
            }
            Self::ArtifactMismatch => {
                f.write_str("build artifact does not match target Studio project")
            }
            Self::ActionNotFound(id) => write!(f, "typed action '{id}' is not declared in DNA"),
            Self::InvalidActionInput(detail) => write!(f, "invalid typed action input: {detail}"),
            Self::UnauthorizedCaller {
                caller_id,
                action_id,
            } => write!(
                f,
                "caller '{caller_id}' is not authorized to invoke action '{action_id}'"
            ),
            Self::InvalidToolchainMatrix(reason) => {
                write!(f, "invalid toolchain self-hosting matrix: {reason}")
            }
            Self::DnaValidation(err) => write!(f, "DNA validation failed: {err}"),
            Self::Package(err) => write!(f, "package operation failed: {err}"),
        }
    }
}

impl core::error::Error for StudioError {}

/// Execution locality and availability classification for every Studio toolchain dependency.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ToolchainAvailability {
    /// Executes natively inside RusticOS Ring-3 guest userspace with zero host tools.
    NativeOnGuest,
    /// Produced by cross-compiling from an external host toolchain for RusticOS targets.
    CrossCompiled,
    /// Executes only on an external host workstation during build or image packaging.
    HostedBuild,
    /// Required native guest toolchain component does not yet exist in RusticOS.
    MissingDependency,
}

impl ToolchainAvailability {
    /// Canonical lowercase identifier for reports and diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NativeOnGuest => "native_on_guest",
            Self::CrossCompiled => "cross_compiled",
            Self::HostedBuild => "hosted_build",
            Self::MissingDependency => "missing_dependency",
        }
    }

    /// Returns `true` only when the component executes natively inside RusticOS guest.
    pub const fn is_native_on_guest(self) -> bool {
        matches!(self, Self::NativeOnGuest)
    }
}

/// Separate progression stages for honest RusticOS self-hosting tracking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SelfHostingStage {
    /// Rebuild a sample RusticOS Studio / C11 guest application into a signed `.rpkg` v2.
    RebuildSampleApp,
    /// Rebuild a core RusticOS developer tool (`rcc`, `rustic-pkg`, or Studio CLI) on guest.
    RebuildTool,
    /// Rebuild `rustic-sdk` and core `no_std` libraries natively on guest.
    RebuildSdk,
    /// Rebuild a complete bootable RusticOS UEFI/kernel/userspace disk image on guest.
    RebuildBootableOsImage,
}

impl SelfHostingStage {
    /// All four self-hosting progression milestones in dependency order.
    pub const ALL: [Self; 4] = [
        Self::RebuildSampleApp,
        Self::RebuildTool,
        Self::RebuildSdk,
        Self::RebuildBootableOsImage,
    ];

    /// Canonical lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RebuildSampleApp => "rebuild_sample_app",
            Self::RebuildTool => "rebuild_tool",
            Self::RebuildSdk => "rebuild_sdk",
            Self::RebuildBootableOsImage => "rebuild_bootable_os_image",
        }
    }
}

/// Single inventoried compiler, linker, SDK, packaging, or host tool entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolchainComponent {
    pub id: String,
    pub display_name: String,
    pub role: String,
    pub availability: ToolchainAvailability,
    pub artifact_path: String,
    pub notes: String,
}

/// Explicit self-hosting status row for one [`SelfHostingStage`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfHostingMilestone {
    pub stage: SelfHostingStage,
    pub achievable_on_guest_today: bool,
    pub current_status: ToolchainAvailability,
    pub bootstrap_inputs: Vec<String>,
    pub external_tools_required: Vec<String>,
    pub verification_summary: String,
}

/// Honest inventory matrix separating native guest capabilities from host-assisted builds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolchainMatrix {
    pub schema_version: String,
    pub components: Vec<ToolchainComponent>,
    pub milestones: Vec<SelfHostingMilestone>,
    /// Structural invariant: host-assisted builds NEVER prove native self-hosting.
    pub host_assisted_proves_self_hosting: bool,
}

impl ToolchainMatrix {
    /// Constructs the honest current RusticOS Wave 5 toolchain & self-hosting inventory.
    pub fn rustic_os_current() -> Self {
        let components = vec![
            ToolchainComponent {
                id: String::from("rcc"),
                display_name: String::from("RusticOS Native C Compiler (rcc v2)"),
                role: String::from("C-to-x86_64-ELF64 compiler"),
                availability: ToolchainAvailability::NativeOnGuest,
                artifact_path: String::from("/bin/rcc.elf"),
                notes: String::from(
                    "Pure no_std typed C compiler executing natively inside RusticOS Ring-3.",
                ),
            },
            ToolchainComponent {
                id: String::from("ld-rustic"),
                display_name: String::from("RusticOS Dynamic Linker (ld-rustic)"),
                role: String::from("Ring-3 ELF64 dynamic linker"),
                availability: ToolchainAvailability::NativeOnGuest,
                artifact_path: String::from("/lib/ld-rustic.so"),
                notes: String::from(
                    "Links DT_NEEDED ELF64 shared objects natively under W^X + PT_GNU_RELRO.",
                ),
            },
            ToolchainComponent {
                id: String::from("rustic-pkg"),
                display_name: String::from("RusticOS Package Validator & Signer"),
                role: String::from("RUSTPKG2 + ApplicationDna Ed25519 validator/signer"),
                availability: ToolchainAvailability::NativeOnGuest,
                artifact_path: String::from("crates/pkg"),
                notes: String::from(
                    "Pure no_std shared package validator and Ed25519 archive signer.",
                ),
            },
            ToolchainComponent {
                id: String::from("rustic-sdk"),
                display_name: String::from("RusticOS Rust SDK (rustic-sdk)"),
                role: String::from("no_std syscall, IPC, RBus, VFS, and UI kit library"),
                availability: ToolchainAvailability::CrossCompiled,
                artifact_path: String::from("crates/sdk"),
                notes: String::from(
                    "Compiled on external host via rustc/cargo for x86_64-unknown-none.",
                ),
            },
            ToolchainComponent {
                id: String::from("rustc-host"),
                display_name: String::from("Host Rust Compiler & Cargo"),
                role: String::from("Host cross-compiler for Rust crates, apps, and kernel"),
                availability: ToolchainAvailability::HostedBuild,
                artifact_path: String::from("host:rustc+cargo"),
                notes: String::from(
                    "External host build tool; required until native guest Rust compiler exists.",
                ),
            },
            ToolchainComponent {
                id: String::from("rust-lld-host"),
                display_name: String::from("Host Static/ELF Linker (rust-lld)"),
                role: String::from("Host linker for Rust ELF64 binaries and kernel image"),
                availability: ToolchainAvailability::HostedBuild,
                artifact_path: String::from("host:rust-lld"),
                notes: String::from("External host static linker used during cross-compilation."),
            },
            ToolchainComponent {
                id: String::from("xtask-mkfs-host"),
                display_name: String::from("Host Image & Filesystem Packager"),
                role: String::from("Builds bootable UEFI disk images, RusticFS images, and ISOs"),
                availability: ToolchainAvailability::HostedBuild,
                artifact_path: String::from("tools/xtask+tools/mkfs"),
                notes: String::from("Runs on build host to assemble bootable OS media."),
            },
            ToolchainComponent {
                id: String::from("rustc-guest"),
                display_name: String::from("Native Guest Rust Compiler"),
                role: String::from("Self-hosted Rust compiler executing inside RusticOS Ring-3"),
                availability: ToolchainAvailability::MissingDependency,
                artifact_path: String::from("missing:/bin/rustc.elf"),
                notes: String::from(
                    "Not yet ported to RusticOS guest; blocks native Rust tool/SDK/OS self-hosting.",
                ),
            },
        ];

        let milestones = vec![
            SelfHostingMilestone {
                stage: SelfHostingStage::RebuildSampleApp,
                achievable_on_guest_today: true,
                current_status: ToolchainAvailability::NativeOnGuest,
                bootstrap_inputs: vec![
                    String::from("/bin/rcc.elf"),
                    String::from("/lib/ld-rustic.so"),
                    String::from("crates/pkg (shared validator & signer)"),
                ],
                external_tools_required: vec![String::from(
                    "host:rustc (only for Rust-source apps)",
                )],
                verification_summary: String::from(
                    "Studio C11/IR sample apps compile and sign on guest via rcc + rustic-pkg; Rust-source sample apps still require host:rustc.",
                ),
            },
            SelfHostingMilestone {
                stage: SelfHostingStage::RebuildTool,
                achievable_on_guest_today: false,
                current_status: ToolchainAvailability::CrossCompiled,
                bootstrap_inputs: vec![
                    String::from("apps/rcc"),
                    String::from("crates/pkg"),
                    String::from("crates/sdk"),
                ],
                external_tools_required: vec![
                    String::from("host:rustc"),
                    String::from("host:cargo"),
                    String::from("host:rust-lld"),
                ],
                verification_summary: String::from(
                    "Core tools are written in Rust and currently require host cross-compilation.",
                ),
            },
            SelfHostingMilestone {
                stage: SelfHostingStage::RebuildSdk,
                achievable_on_guest_today: false,
                current_status: ToolchainAvailability::CrossCompiled,
                bootstrap_inputs: vec![
                    String::from("crates/abi"),
                    String::from("crates/rbus"),
                    String::from("crates/sdk"),
                ],
                external_tools_required: vec![
                    String::from("host:rustc"),
                    String::from("host:cargo"),
                    String::from("host:rust-lld"),
                ],
                verification_summary: String::from(
                    "Rebuilding rustic-sdk natively on guest is blocked by missing native rustc-guest.",
                ),
            },
            SelfHostingMilestone {
                stage: SelfHostingStage::RebuildBootableOsImage,
                achievable_on_guest_today: false,
                current_status: ToolchainAvailability::HostedBuild,
                bootstrap_inputs: vec![
                    String::from("kernel/"),
                    String::from("crates/*"),
                    String::from("apps/*"),
                    String::from("tools/xtask"),
                    String::from("tools/mkfs"),
                ],
                external_tools_required: vec![
                    String::from("host:rustc"),
                    String::from("host:cargo"),
                    String::from("host:rust-lld"),
                    String::from("host:xtask"),
                    String::from("host:mkfs"),
                    String::from("host:ovmf-firmware"),
                ],
                verification_summary: String::from(
                    "Bootable UEFI image creation remains host-assisted; does not claim full OS self-hosting.",
                ),
            },
        ];

        Self {
            schema_version: String::from(STUDIO_SCHEMA),
            components,
            milestones,
            host_assisted_proves_self_hosting: HOST_ASSISTED_PROVES_SELF_HOSTING,
        }
    }

    /// Returns a deduplicated sorted list of all external tools still required.
    pub fn remaining_external_tools(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for comp in &self.components {
            match comp.availability {
                ToolchainAvailability::HostedBuild
                | ToolchainAvailability::CrossCompiled
                | ToolchainAvailability::MissingDependency => {
                    set.insert(comp.id.clone());
                }
                ToolchainAvailability::NativeOnGuest => {}
            }
        }
        for ms in &self.milestones {
            for tool in &ms.external_tools_required {
                set.insert(tool.clone());
            }
        }
        set.into_iter().collect()
    }

    /// Filters toolchain components matching a given [`ToolchainAvailability`].
    pub fn components_with_status(
        &self,
        status: ToolchainAvailability,
    ) -> Vec<&ToolchainComponent> {
        self.components
            .iter()
            .filter(|c| c.availability == status)
            .collect()
    }

    /// Looks up the milestone record for a specific [`SelfHostingStage`].
    pub fn milestone(&self, stage: SelfHostingStage) -> Option<&SelfHostingMilestone> {
        self.milestones.iter().find(|m| m.stage == stage)
    }

    /// Returns `true` ONLY when every stage is natively achievable on guest with zero external tools.
    pub fn is_fully_self_hosting(&self) -> bool {
        !self.host_assisted_proves_self_hosting
            && self.milestones.len() == SelfHostingStage::ALL.len()
            && self.milestones.iter().all(|m| {
                m.achievable_on_guest_today
                    && m.current_status == ToolchainAvailability::NativeOnGuest
                    && m.external_tools_required.is_empty()
            })
            && self
                .components
                .iter()
                .all(|c| c.availability == ToolchainAvailability::NativeOnGuest)
    }

    /// Validates structural honesty invariants on this matrix.
    pub fn validate(&self) -> Result<(), StudioError> {
        if self.schema_version != STUDIO_SCHEMA {
            return Err(StudioError::InvalidToolchainMatrix("wrong schema version"));
        }
        if self.host_assisted_proves_self_hosting {
            return Err(StudioError::InvalidToolchainMatrix(
                "host-assisted builds can never prove self-hosting",
            ));
        }
        for stage in SelfHostingStage::ALL {
            if self.milestone(stage).is_none() {
                return Err(StudioError::InvalidToolchainMatrix(
                    "missing required self-hosting progression stage",
                ));
            }
        }
        Ok(())
    }
}

pub(crate) fn is_valid_studio_ident(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 96
        && !raw.starts_with('.')
        && !raw.starts_with('-')
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

pub(crate) fn is_valid_studio_text(raw: &str) -> bool {
    !raw.trim().is_empty()
        && raw.len() <= MAX_STUDIO_TEXT_LEN
        && !raw.bytes().any(|b| b < 0x20 || b == 0x7f)
}

pub(crate) fn is_forbidden_sensitive_path(path: &str) -> bool {
    let lower = path.trim().to_ascii_lowercase();
    lower == "/vault"
        || lower.starts_with("/vault/")
        || lower.contains("/vault/")
        || lower == "/etc/shadow"
        || lower == "/etc/keyring"
        || lower.starts_with("/etc/keyring/")
        || lower == "/etc/agents/policy"
        || lower.starts_with("/etc/agents/policy/")
}

pub(crate) fn validate_relative_project_path(path: &str) -> Result<(), StudioError> {
    if path.is_empty()
        || path.len() > MAX_STUDIO_TEXT_LEN
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
        || is_forbidden_sensitive_path(path)
    {
        return Err(StudioError::InvalidPath(path.to_string()));
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(StudioError::InvalidPath(path.to_string()));
        }
    }
    Ok(())
}
