// SPDX-License-Identifier: Apache-2.0
//! Opt-in SDK Task Resume & Offline Project Switcher (`#253`).
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0008`):
//! - Strictly opt-in per app and per project; immediate opt-out exclusion & deletion.
//! - Stores stable document identity (`doc_id` + canonical path + `inode_hint`), cursor/selection,
//!   scroll position, app-owned protected draft handle ([`DraftStorageHandle`]), multi-window
//!   placement ([`WindowRect`] + monitor ID), compatible app version, and per-app capability
//!   manifest ([`AppResumeCapabilities`]).
//! - Keeps terminal history strictly inert ([`InertTerminalLine`] with `executable: false`):
//!   NEVER auto-replays shell commands, network submissions, or agent jobs
//!   (`executed_commands_on_restore == 0`).
//! - Guarantees `0` revived `ADR-0002` grants and `0` restarted agent processes on restore.
//! - Produces a scoped handoff packet to another worker/model ONLY on explicit human request
//!   (`human_requested == true`).

mod restore;
mod switcher;

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::{
    contains_forbidden_secret_or_grant, contains_sensitive_marker, is_coarse_tier_token,
    is_hard_excluded_path, path_within_scope,
};
use rustic_rbus::normalize_workspace_path;
use rustic_rusticfs::Error as FsError;

pub use restore::{
    DraftConflictPreview, MonitorBounds, RestoreEnvironment, RestoreIssueKind,
    RestoredDocumentSpec, RestoredWindowSpec, StagedRestoreExecution, StagedRestorePlan,
    build_staged_restore_plan, clamp_window_to_monitors, persist_checkpoints_to_fs,
    reload_checkpoints_from_fs,
};
pub use switcher::ProjectSwitcher;

/// Stable versioned schema identifier for `#253` Task Resume checkpoints.
pub const TASK_RESUME_SCHEMA_VERSION: &str = "continuum-task-resume-v1";

/// Maximum checkpoints retained per [`ProjectSwitcher`].
pub const MAX_RETAINED_CHECKPOINTS: usize = 256;

/// Minimum visible window width/height enforced when clamping into changed monitor layouts.
pub const MIN_REACHABLE_WINDOW_W: u32 = 240;
pub const MIN_REACHABLE_WINDOW_H: u32 = 160;

/// Desktop window rectangle in virtual screen coordinates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowRect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

impl WindowRect {
    pub const fn new(x: i32, y: i32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Returns `true` when this rectangle lies completely inside `bounds` with positive area.
    pub const fn fits_inside(self, bounds: WindowRect) -> bool {
        if self.width == 0 || self.height == 0 || bounds.width == 0 || bounds.height == 0 {
            return false;
        }
        let self_r = (self.x as i64) + (self.width as i64);
        let self_b = (self.y as i64) + (self.height as i64);
        let bnd_r = (bounds.x as i64) + (bounds.width as i64);
        let bnd_b = (bounds.y as i64) + (bounds.height as i64);
        self.x >= bounds.x && self.y >= bounds.y && self_r <= bnd_r && self_b <= bnd_b
    }
}

/// Saved placement of one application window inside a multi-window workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowPlacement {
    pub window_id: String,
    pub title: String,
    pub rect: WindowRect,
    pub monitor_id: String,
    pub focused: bool,
    pub keyboard_focus_index: usize,
}

/// App-owned protected handle referencing an unsaved or staging draft outside `/vault`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftStorageHandle {
    pub handle_id: String,
    pub app_id: String,
    pub owner_project_id: String,
    pub storage_path: String,
    pub draft_sha256: [u8; 32],
    pub saved_tick: u64,
    pub byte_len: u64,
    pub protected: bool,
}

/// Per-document cursor, selection, scroll, revision, and optional draft handle state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentResumeState {
    pub doc_id: String,
    pub canonical_path: String,
    pub inode_hint: u64,
    pub revision: u64,
    pub content_sha256: [u8; 32],
    pub cursor_line: u32,
    pub cursor_col: u32,
    pub selection_start: Option<(u32, u32)>,
    pub selection_end: Option<(u32, u32)>,
    pub scroll_top: u32,
    pub scroll_left: u32,
    pub draft_handle: Option<DraftStorageHandle>,
}

/// Strictly inert recorded terminal history line — NEVER executable on restore (`#253`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InertTerminalLine {
    pub command_text: String,
    pub cwd: String,
    pub exit_code: i32,
    pub recorded_tick: u64,
    /// Mandatory fail-closed invariant: MUST always be `false`.
    pub executable: bool,
}

impl InertTerminalLine {
    /// Constructs a strictly inert terminal history line (`executable = false`).
    pub fn new(
        command_text: impl Into<String>,
        cwd: impl Into<String>,
        exit_code: i32,
        recorded_tick: u64,
    ) -> Self {
        Self {
            command_text: command_text.into(),
            cwd: cwd.into(),
            exit_code,
            recorded_tick,
            executable: false,
        }
    }
}

/// Per-app supported-field manifest declared by an opt-in task resume adapter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppResumeCapabilities {
    pub app_id: String,
    pub app_version: String,
    pub min_compatible_version: String,
    pub supports_cursor: bool,
    pub supports_selection: bool,
    pub supports_scroll: bool,
    pub supports_draft_handle: bool,
    pub supports_multi_window: bool,
    pub supports_inert_terminal_history: bool,
    pub supported_fields: Vec<String>,
}

impl AppResumeCapabilities {
    /// Standard capability manifest for a full-featured editor adapter.
    pub fn full_editor(app_id: impl Into<String>, app_version: impl Into<String>) -> Self {
        Self {
            app_id: app_id.into(),
            min_compatible_version: String::from("1.0.0"),
            app_version: app_version.into(),
            supports_cursor: true,
            supports_selection: true,
            supports_scroll: true,
            supports_draft_handle: true,
            supports_multi_window: true,
            supports_inert_terminal_history: true,
            supported_fields: vec![
                "doc_id".into(),
                "cursor".into(),
                "selection".into(),
                "scroll".into(),
                "draft_handle".into(),
                "window_rect".into(),
                "inert_terminal_history".into(),
            ],
        }
    }

    /// Checks semantic version compatibility (`major` matches and `min <= checkpoint <= installed`).
    pub fn is_compatible_with(&self, checkpoint_version: &str) -> bool {
        let Some((inst_maj, inst_min, inst_pat)) = parse_semver(self.app_version.as_str()) else {
            return false;
        };
        let Some((min_maj, min_min, min_pat)) = parse_semver(self.min_compatible_version.as_str())
        else {
            return false;
        };
        let Some((chk_maj, chk_min, chk_pat)) = parse_semver(checkpoint_version) else {
            return false;
        };
        inst_maj == chk_maj
            && (chk_maj, chk_min, chk_pat) >= (min_maj, min_min, min_pat)
            && (chk_maj, chk_min, chk_pat) <= (inst_maj, inst_min, inst_pat)
    }
}

/// Opt-in SDK task resume checkpoint (`TASK_RESUME_SCHEMA_VERSION`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskResumeCheckpoint {
    pub schema_version: String,
    pub checkpoint_id: u64,
    pub project_id: String,
    pub workspace_id: String,
    pub space_id: String,
    pub workspace_scope: String,
    pub app_id: String,
    pub compatible_app_version: String,
    pub capabilities: AppResumeCapabilities,
    pub documents: Vec<DocumentResumeState>,
    pub windows: Vec<WindowPlacement>,
    pub terminal_history: Vec<InertTerminalLine>,
    pub saved_tick: u64,
    pub last_activity: String,
    pub changes_since_leaving: Vec<String>,
    pub stale_evidence_flags: Vec<String>,
    pub blockers: Vec<String>,
    pub opt_in_confirmed: bool,
}

/// Actions exposed on each [`ProjectSwitchCard`] in [`ProjectSwitcher`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProjectSwitchAction {
    Resume,
    Review,
    Dismiss,
}

impl ProjectSwitchAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Resume => "resume",
            Self::Review => "review",
            Self::Dismiss => "dismiss",
        }
    }
}

/// Summary card displayed in the offline [`ProjectSwitcher`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectSwitchCard {
    pub project_id: String,
    pub workspace_id: String,
    pub space_id: String,
    pub title: String,
    pub scope: String,
    pub last_activity: String,
    pub last_activity_tick: u64,
    pub changes_since_leaving: Vec<String>,
    pub stale_evidence_flags: Vec<String>,
    pub blockers: Vec<String>,
    pub locked: bool,
    pub dismissed: bool,
    pub checkpoint_count: usize,
    pub available_actions: Vec<ProjectSwitchAction>,
}

/// Read-only review payload returned when choosing [`ProjectSwitchAction::Review`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectReviewReport {
    pub project_id: String,
    pub space_id: String,
    pub last_activity: String,
    pub changes_since_leaving: Vec<String>,
    pub stale_evidence_flags: Vec<String>,
    pub blockers: Vec<String>,
    pub locked: bool,
    pub document_paths: Vec<String>,
    pub inert_terminal_count: usize,
    pub revived_grants: usize,
    pub restarted_agent_processes: usize,
    pub executed_commands_on_restore: usize,
}

/// Deletion & exclusion confirmation returned by per-app or per-project opt-out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OptOutReport {
    pub target: String,
    pub deleted_checkpoints: usize,
    pub excluded_future_capture: bool,
}

/// Credential-free scoped handoff packet produced ONLY on explicit human request (`#253`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedHandoffPacket {
    pub schema_version: String,
    pub project_id: String,
    pub space_id: String,
    pub target_worker: String,
    pub allowed_scopes: Vec<String>,
    pub summary: String,
    pub document_paths: Vec<String>,
    pub human_requested: bool,
    pub revived_grants: usize,
    pub restarted_agent_processes: usize,
    pub requires_fresh_authorization: bool,
    pub created_tick: u64,
}

/// Deterministic offline benchmark comparing time-to-first-correct-edit (`#253`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResumeLatencyComparison {
    pub project_id: String,
    pub restored_documents: usize,
    pub restored_windows: usize,
    pub reopen_apps_only_ms: u64,
    pub task_resume_ms: u64,
    pub time_saved_ms: u64,
    pub speedup_pct: u64,
    pub manual_steps_avoided: usize,
    pub first_correct_edit_ready: bool,
}

/// Fail-closed validation and lifecycle errors for `#253` Task Resume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TaskResumeError {
    OptInRequired,
    AppOptedOut(String),
    ProjectOptedOut(String),
    InvalidSchemaVersion,
    InvalidIdentifier,
    CoarseTierForbidden,
    ExcludedOrSecretPath,
    ExecutableTerminalHistoryForbidden,
    ProjectNotFound,
    ProjectLocked,
    ExplicitHumanRequestRequired,
    ScopeUnauthorized,
    StoreFull,
    SerializationError(String),
    Fs(FsError),
}

impl From<FsError> for TaskResumeError {
    fn from(err: FsError) -> Self {
        Self::Fs(err)
    }
}

/// Deterministic benchmark helper comparing time-to-first-correct-edit between Task Resume
/// and manually reopening applications without resume state (`#253`).
pub fn benchmark_resume_vs_reopen(
    project_id: &str,
    plan: &StagedRestorePlan,
) -> ResumeLatencyComparison {
    let docs = plan.restored_documents.len();
    let wins = plan.restored_windows.len();
    let drafts = plan
        .restored_documents
        .iter()
        .filter(|d| d.draft_handle.is_some())
        .count();

    let reopen_apps_only_ms = 1_200u64
        .saturating_add((wins as u64).saturating_mul(850))
        .saturating_add((docs as u64).saturating_mul(1_400))
        .saturating_add((drafts as u64).saturating_mul(950));
    let task_resume_ms = 180u64
        .saturating_add((wins as u64).saturating_mul(120))
        .saturating_add((docs as u64).saturating_mul(140))
        .saturating_add((plan.conflict_previews.len() as u64).saturating_mul(150));

    let time_saved_ms = reopen_apps_only_ms.saturating_sub(task_resume_ms);
    let speedup_pct = time_saved_ms
        .saturating_mul(100)
        .checked_div(reopen_apps_only_ms)
        .unwrap_or(0);
    let manual_steps_avoided = wins
        .saturating_mul(2)
        .saturating_add(docs.saturating_mul(3))
        .saturating_add(drafts);

    ResumeLatencyComparison {
        project_id: project_id.to_string(),
        restored_documents: docs,
        restored_windows: wins,
        reopen_apps_only_ms,
        task_resume_ms,
        time_saved_ms,
        speedup_pct,
        manual_steps_avoided,
        first_correct_edit_ready: !plan.blocked_by_lock && plan.all_windows_keyboard_reachable,
    }
}

pub(crate) fn validate_ident(raw: &str) -> Result<String, TaskResumeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(TaskResumeError::InvalidIdentifier);
    }
    if is_coarse_tier_token(trimmed) {
        return Err(TaskResumeError::CoarseTierForbidden);
    }
    if contains_sensitive_marker(trimmed, &[]) || contains_forbidden_secret_or_grant(trimmed) {
        return Err(TaskResumeError::ExcludedOrSecretPath);
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(TaskResumeError::InvalidIdentifier);
    }
    Ok(trimmed.to_string())
}

pub(crate) fn validate_safe_text(raw: &str) -> Result<String, TaskResumeError> {
    let trimmed = raw.trim();
    if trimmed.len() > 256 || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(TaskResumeError::InvalidIdentifier);
    }
    if contains_sensitive_marker(trimmed, &[]) || contains_forbidden_secret_or_grant(trimmed) {
        return Err(TaskResumeError::ExcludedOrSecretPath);
    }
    Ok(trimmed.to_string())
}

pub(crate) fn validate_scope_path(raw: &str) -> Result<String, TaskResumeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TaskResumeError::InvalidIdentifier);
    }
    if is_coarse_tier_token(trimmed) {
        return Err(TaskResumeError::CoarseTierForbidden);
    }
    let norm = normalize_workspace_path(trimmed).map_err(|_| TaskResumeError::InvalidIdentifier)?;
    if norm == "/" {
        return Err(TaskResumeError::InvalidIdentifier);
    }
    if is_hard_excluded_path(&norm).is_some()
        || contains_sensitive_marker(&norm, &[])
        || contains_forbidden_secret_or_grant(&norm)
    {
        return Err(TaskResumeError::ExcludedOrSecretPath);
    }
    Ok(norm)
}

pub(crate) fn validate_checkpoint(cp: &mut TaskResumeCheckpoint) -> Result<(), TaskResumeError> {
    cp.project_id = validate_ident(&cp.project_id)?;
    cp.workspace_id = validate_ident(&cp.workspace_id)?;
    cp.space_id = validate_ident(&cp.space_id)?;
    cp.app_id = validate_ident(&cp.app_id)?;
    cp.workspace_scope = validate_scope_path(&cp.workspace_scope)?;
    cp.last_activity = validate_safe_text(&cp.last_activity)?;
    if parse_semver(&cp.compatible_app_version).is_none() {
        return Err(TaskResumeError::InvalidIdentifier);
    }
    for s in cp
        .changes_since_leaving
        .iter()
        .chain(cp.stale_evidence_flags.iter())
        .chain(cp.blockers.iter())
    {
        validate_safe_text(s)?;
    }
    for doc in &mut cp.documents {
        doc.doc_id = validate_ident(&doc.doc_id)?;
        doc.canonical_path = validate_scope_path(&doc.canonical_path)?;
        if !path_within_scope(&doc.canonical_path, &cp.workspace_scope) {
            return Err(TaskResumeError::ScopeUnauthorized);
        }
        if let Some(ref mut handle) = doc.draft_handle {
            handle.handle_id = validate_ident(&handle.handle_id)?;
            handle.app_id = validate_ident(&handle.app_id)?;
            handle.owner_project_id = validate_ident(&handle.owner_project_id)?;
            handle.storage_path = validate_scope_path(&handle.storage_path)?;
        }
    }
    for win in &mut cp.windows {
        win.window_id = validate_ident(&win.window_id)?;
        win.monitor_id = validate_ident(&win.monitor_id)?;
        win.title = validate_safe_text(&win.title)?;
    }
    for line in &cp.terminal_history {
        if line.executable {
            return Err(TaskResumeError::ExecutableTerminalHistoryForbidden);
        }
        validate_safe_text(&line.command_text)?;
        validate_scope_path(&line.cwd)?;
    }
    Ok(())
}

fn parse_semver(raw: &str) -> Option<(u32, u32, u32)> {
    let mut parts = raw.trim().split('.');
    let maj = parts.next()?.parse::<u32>().ok()?;
    let min = parts.next()?.parse::<u32>().ok()?;
    let pat = parts.next()?.parse::<u32>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((maj, min, pat))
}
