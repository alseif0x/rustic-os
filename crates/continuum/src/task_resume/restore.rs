// SPDX-License-Identifier: Apache-2.0
//! Staged restore planning, monitor layout clamping, moved-file & newer-draft conflict
//! detection, and ordinary-file `RusticFS` checkpoint persistence for `#253` Task Resume.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_agent::hex_encode_digest;
use rustic_crypto::sha256;
use rustic_rusticfs::{BlockDevice, Error as FsError, FileKind, RusticFs, TreePath, TreeRef};

use crate::fixture5::{read_fs_file, write_fs_file};

use super::{
    AppResumeCapabilities, DocumentResumeState, DraftStorageHandle, InertTerminalLine,
    MIN_REACHABLE_WINDOW_H, MIN_REACHABLE_WINDOW_W, TASK_RESUME_SCHEMA_VERSION,
    TaskResumeCheckpoint, TaskResumeError, WindowPlacement, WindowRect,
};

/// Visible bounds of one attached display monitor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonitorBounds {
    pub monitor_id: String,
    pub rect: WindowRect,
    pub is_primary: bool,
}

/// Active desktop environment queried during staged restore planning.
#[derive(Clone, Debug, Default)]
pub struct RestoreEnvironment {
    pub installed_adapters: BTreeMap<String, AppResumeCapabilities>,
    pub monitors: Vec<MonitorBounds>,
    /// Optional map from `doc_id` -> saved tick of a newer draft found on disk.
    pub newer_draft_ticks: BTreeMap<String, u64>,
}

/// Non-fatal or blocking condition detected while preparing a staged restore.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestoreIssueKind {
    MissingAppAdapter {
        app_id: String,
        missing_fields: Vec<String>,
    },
    IncompatibleAppVersion {
        app_id: String,
        checkpoint_version: String,
        installed_version: String,
    },
    FileMovedOrRenamed {
        doc_id: String,
        old_path: String,
        new_path: String,
        object_id: u64,
    },
    FileMissing {
        doc_id: String,
        path: String,
    },
    MonitorLayoutChanged {
        window_id: String,
        original_monitor: String,
        relocated_monitor: String,
        clamped_rect: WindowRect,
    },
    ProjectLocked {
        project_id: String,
    },
    NewerDraftOrLiveEditConflict {
        doc_id: String,
        path: String,
        preserved_live_edit: bool,
    },
}

/// Preview surfaced whenever a live file or newer draft differs from the saved checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftConflictPreview {
    pub doc_id: String,
    pub path: String,
    pub checkpoint_revision: u64,
    pub live_revision: u64,
    pub checkpoint_sha256: [u8; 32],
    pub live_sha256: [u8; 32],
    pub draft_handle_id: Option<String>,
    pub preserved_live_edit: bool,
    pub summary: String,
}

/// Resolved window placement guaranteed to sit inside visible desktop bounds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoredWindowSpec {
    pub window_id: String,
    pub app_id: String,
    pub title: String,
    pub monitor_id: String,
    pub rect: WindowRect,
    pub focused: bool,
    pub keyboard_focus_index: usize,
    pub keyboard_reachable: bool,
    pub relocated: bool,
}

/// Resolved document state ready for staged restore without overwriting concurrent human edits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoredDocumentSpec {
    pub doc_id: String,
    pub app_id: String,
    pub resolved_path: String,
    pub original_path: String,
    pub cursor_line: u32,
    pub cursor_col: u32,
    pub selection_start: Option<(u32, u32)>,
    pub selection_end: Option<(u32, u32)>,
    pub scroll_top: u32,
    pub scroll_left: u32,
    pub draft_handle: Option<DraftStorageHandle>,
    pub moved: bool,
    pub live_edit_preserved: bool,
}

/// Complete read-only staged restore plan built before opening any window or app state (`#253`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedRestorePlan {
    pub schema_version: String,
    pub project_id: String,
    pub space_id: String,
    pub partial_restore: bool,
    pub blocked_by_lock: bool,
    pub restored_documents: Vec<RestoredDocumentSpec>,
    pub restored_windows: Vec<RestoredWindowSpec>,
    pub inert_terminal_lines: Vec<InertTerminalLine>,
    pub conflict_previews: Vec<DraftConflictPreview>,
    pub issues: Vec<RestoreIssueKind>,
    pub missing_app_states: Vec<String>,
    pub executed_commands_on_restore: usize,
    pub revived_grants: usize,
    pub restarted_agent_processes: usize,
    pub all_windows_keyboard_reachable: bool,
}

/// Result of executing a [`StagedRestorePlan`] idempotently with duplicate-free retry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedRestoreExecution {
    pub project_id: String,
    pub partial_restore: bool,
    pub newly_opened_windows: Vec<RestoredWindowSpec>,
    pub skipped_duplicate_windows: Vec<String>,
    pub newly_restored_docs: Vec<RestoredDocumentSpec>,
    pub skipped_duplicate_docs: Vec<String>,
    pub duplicate_count: usize,
    pub inert_terminal_lines_displayed: usize,
    pub executed_commands_on_restore: usize,
    pub revived_grants: usize,
    pub restarted_agent_processes: usize,
    pub conflict_previews: Vec<DraftConflictPreview>,
    pub missing_app_states: Vec<String>,
    pub issues: Vec<RestoreIssueKind>,
}

/// Clamps `rect` cleanly into the matching monitor (or primary/first visible monitor if the
/// saved monitor disappeared) so the window is guaranteed visible and keyboard-reachable.
pub fn clamp_window_to_monitors(
    rect: WindowRect,
    saved_monitor_id: &str,
    monitors: &[MonitorBounds],
) -> (String, WindowRect, bool) {
    if monitors.is_empty() {
        let fallback = WindowRect::new(0, 0, 1280, 720);
        let clamped = clamp_rect_into_bounds(rect, fallback);
        return ("default-monitor".into(), clamped, clamped != rect);
    }

    let target = monitors
        .iter()
        .find(|m| m.monitor_id == saved_monitor_id)
        .or_else(|| monitors.iter().find(|m| m.is_primary))
        .unwrap_or(&monitors[0]);

    let monitor_changed = target.monitor_id != saved_monitor_id;
    let clamped = clamp_rect_into_bounds(rect, target.rect);
    let relocated = monitor_changed || clamped != rect;
    (target.monitor_id.clone(), clamped, relocated)
}

fn clamp_rect_into_bounds(rect: WindowRect, bounds: WindowRect) -> WindowRect {
    let min_w = MIN_REACHABLE_WINDOW_W.min(bounds.width.max(1));
    let min_h = MIN_REACHABLE_WINDOW_H.min(bounds.height.max(1));
    let width = rect.width.clamp(min_w, bounds.width.max(1));
    let height = rect.height.clamp(min_h, bounds.height.max(1));
    let max_x = bounds
        .x
        .saturating_add(bounds.width.saturating_sub(width) as i32);
    let max_y = bounds
        .y
        .saturating_add(bounds.height.saturating_sub(height) as i32);
    let x = rect.x.clamp(bounds.x, max_x.max(bounds.x));
    let y = rect.y.clamp(bounds.y, max_y.max(bounds.y));
    WindowRect::new(x, y, width, height)
}

/// Builds a [`StagedRestorePlan`] inspecting real live `RusticFs<D>` state and `env`.
pub fn build_staged_restore_plan<D: BlockDevice>(
    project_id: &str,
    space_id: &str,
    scope: &str,
    locked: bool,
    checkpoints: &[TaskResumeCheckpoint],
    fs: &RusticFs<D>,
    env: &RestoreEnvironment,
) -> Result<StagedRestorePlan, TaskResumeError> {
    let mut restored_documents = Vec::new();
    let mut restored_windows = Vec::new();
    let mut inert_terminal_lines = Vec::new();
    let mut conflict_previews = Vec::new();
    let mut issues = Vec::new();
    let mut missing_app_states = Vec::new();
    let mut partial_restore = false;

    if locked {
        issues.push(RestoreIssueKind::ProjectLocked {
            project_id: project_id.to_string(),
        });
        return Ok(StagedRestorePlan {
            schema_version: TASK_RESUME_SCHEMA_VERSION.to_string(),
            project_id: project_id.to_string(),
            space_id: space_id.to_string(),
            partial_restore: true,
            blocked_by_lock: true,
            restored_documents,
            restored_windows,
            inert_terminal_lines,
            conflict_previews,
            issues,
            missing_app_states,
            executed_commands_on_restore: 0,
            revived_grants: 0,
            restarted_agent_processes: 0,
            all_windows_keyboard_reachable: true,
        });
    }

    let inode_index = index_scope_inodes(fs, scope)?;

    for cp in checkpoints {
        // Strictly enforce inert terminal history even on loaded/deserialized checkpoints.
        for line in &cp.terminal_history {
            if line.executable {
                return Err(TaskResumeError::ExecutableTerminalHistoryForbidden);
            }
        }

        let Some(installed) = env.installed_adapters.get(&cp.app_id) else {
            partial_restore = true;
            let missing_fields = cp.capabilities.supported_fields.clone();
            issues.push(RestoreIssueKind::MissingAppAdapter {
                app_id: cp.app_id.clone(),
                missing_fields,
            });
            missing_app_states.push(format!(
                "adapter '{}' missing: {} doc(s) and {} window(s) skipped (partial restore)",
                cp.app_id,
                cp.documents.len(),
                cp.windows.len()
            ));
            continue;
        };

        if !installed.is_compatible_with(&cp.compatible_app_version) {
            partial_restore = true;
            issues.push(RestoreIssueKind::IncompatibleAppVersion {
                app_id: cp.app_id.clone(),
                checkpoint_version: cp.compatible_app_version.clone(),
                installed_version: installed.app_version.clone(),
            });
            missing_app_states.push(format!(
                "adapter '{}' version {} incompatible with checkpoint {}",
                cp.app_id, installed.app_version, cp.compatible_app_version
            ));
            continue;
        }

        for doc in &cp.documents {
            let (resolved_path, moved, live_stat) =
                match fs.stat(TreePath::new(TreeRef::Live, &doc.canonical_path)) {
                    Ok(st) => (doc.canonical_path.clone(), false, Some(st)),
                    Err(FsError::NotFound) => {
                        if let Some((new_path, st)) = inode_index.get(&doc.inode_hint) {
                            partial_restore = true;
                            issues.push(RestoreIssueKind::FileMovedOrRenamed {
                                doc_id: doc.doc_id.clone(),
                                old_path: doc.canonical_path.clone(),
                                new_path: new_path.clone(),
                                object_id: st.ino,
                            });
                            (new_path.clone(), true, Some(*st))
                        } else {
                            partial_restore = true;
                            issues.push(RestoreIssueKind::FileMissing {
                                doc_id: doc.doc_id.clone(),
                                path: doc.canonical_path.clone(),
                            });
                            missing_app_states.push(format!(
                                "missing document '{}' at {}",
                                doc.doc_id, doc.canonical_path
                            ));
                            continue;
                        }
                    }
                    Err(err) => return Err(TaskResumeError::Fs(err)),
                };

            let mut live_edit_preserved = false;
            if let Some(st) = live_stat {
                let live_bytes = read_fs_file(fs, TreeRef::Live, &resolved_path)?;
                let live_sha = sha256(&live_bytes);
                let live_changed = st.generation != doc.revision || live_sha != doc.content_sha256;
                let newer_draft = env
                    .newer_draft_ticks
                    .get(&doc.doc_id)
                    .is_some_and(|&t| t > cp.saved_tick);
                if live_changed || newer_draft {
                    partial_restore = true;
                    live_edit_preserved = true;
                    issues.push(RestoreIssueKind::NewerDraftOrLiveEditConflict {
                        doc_id: doc.doc_id.clone(),
                        path: resolved_path.clone(),
                        preserved_live_edit: true,
                    });
                    conflict_previews.push(DraftConflictPreview {
                        doc_id: doc.doc_id.clone(),
                        path: resolved_path.clone(),
                        checkpoint_revision: doc.revision,
                        live_revision: st.generation,
                        checkpoint_sha256: doc.content_sha256,
                        live_sha256: live_sha,
                        draft_handle_id: doc.draft_handle.as_ref().map(|h| h.handle_id.clone()),
                        preserved_live_edit: true,
                        summary: format!(
                            "Preserved concurrent live edit on {} (rev {} -> {}); checkpoint draft available for manual merge preview.",
                            resolved_path, doc.revision, st.generation
                        ),
                    });
                }
            }

            restored_documents.push(RestoredDocumentSpec {
                doc_id: doc.doc_id.clone(),
                app_id: cp.app_id.clone(),
                resolved_path,
                original_path: doc.canonical_path.clone(),
                cursor_line: if installed.supports_cursor {
                    doc.cursor_line
                } else {
                    0
                },
                cursor_col: if installed.supports_cursor {
                    doc.cursor_col
                } else {
                    0
                },
                selection_start: if installed.supports_selection {
                    doc.selection_start
                } else {
                    None
                },
                selection_end: if installed.supports_selection {
                    doc.selection_end
                } else {
                    None
                },
                scroll_top: if installed.supports_scroll {
                    doc.scroll_top
                } else {
                    0
                },
                scroll_left: if installed.supports_scroll {
                    doc.scroll_left
                } else {
                    0
                },
                draft_handle: if installed.supports_draft_handle {
                    doc.draft_handle.clone()
                } else {
                    None
                },
                moved,
                live_edit_preserved,
            });
        }

        for win in &cp.windows {
            let (relocated_monitor, clamped_rect, relocated) =
                clamp_window_to_monitors(win.rect, &win.monitor_id, &env.monitors);
            if relocated {
                issues.push(RestoreIssueKind::MonitorLayoutChanged {
                    window_id: win.window_id.clone(),
                    original_monitor: win.monitor_id.clone(),
                    relocated_monitor: relocated_monitor.clone(),
                    clamped_rect,
                });
            }
            let reachable = env.monitors.is_empty()
                || env
                    .monitors
                    .iter()
                    .find(|m| m.monitor_id == relocated_monitor)
                    .is_some_and(|m| clamped_rect.fits_inside(m.rect));
            restored_windows.push(RestoredWindowSpec {
                window_id: win.window_id.clone(),
                app_id: cp.app_id.clone(),
                title: win.title.clone(),
                monitor_id: relocated_monitor,
                rect: clamped_rect,
                focused: win.focused,
                keyboard_focus_index: win.keyboard_focus_index,
                keyboard_reachable: reachable,
                relocated,
            });
        }

        if installed.supports_inert_terminal_history {
            for line in &cp.terminal_history {
                inert_terminal_lines.push(InertTerminalLine::new(
                    line.command_text.clone(),
                    line.cwd.clone(),
                    line.exit_code,
                    line.recorded_tick,
                ));
            }
        }
    }

    let all_windows_keyboard_reachable = restored_windows.iter().all(|w| w.keyboard_reachable);
    Ok(StagedRestorePlan {
        schema_version: TASK_RESUME_SCHEMA_VERSION.to_string(),
        project_id: project_id.to_string(),
        space_id: space_id.to_string(),
        partial_restore,
        blocked_by_lock: false,
        restored_documents,
        restored_windows,
        inert_terminal_lines,
        conflict_previews,
        issues,
        missing_app_states,
        executed_commands_on_restore: 0,
        revived_grants: 0,
        restarted_agent_processes: 0,
        all_windows_keyboard_reachable,
    })
}

fn index_scope_inodes<D: BlockDevice>(
    fs: &RusticFs<D>,
    scope: &str,
) -> Result<BTreeMap<u64, (String, rustic_rusticfs::Stat)>, TaskResumeError> {
    let mut index = BTreeMap::new();
    let clean = scope.trim_end_matches('/');
    if fs.stat(TreePath::new(TreeRef::Live, clean)).is_err() {
        return Ok(index);
    }
    walk_inodes(fs, clean, &mut index)?;
    Ok(index)
}

fn walk_inodes<D: BlockDevice>(
    fs: &RusticFs<D>,
    dir: &str,
    out: &mut BTreeMap<u64, (String, rustic_rusticfs::Stat)>,
) -> Result<(), TaskResumeError> {
    let entries = fs.readdir(TreePath::new(TreeRef::Live, dir))?;
    for entry in entries {
        let child = format!("{dir}/{}", entry.name);
        match entry.kind {
            FileKind::Directory => walk_inodes(fs, &child, out)?,
            FileKind::File => {
                let st = fs.stat(TreePath::new(TreeRef::Live, &child))?;
                out.insert(st.ino, (child, st));
            }
            FileKind::Symlink => {}
        }
    }
    Ok(())
}

/// Persists opt-in task resume checkpoints as an ordinary UTF-8 metadata file on `RusticFs<D>`
/// (`ADR-0005`: zero custom filesystem metadata sectors, zero stored secrets or grants).
pub fn persist_checkpoints_to_fs<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    path: &str,
    checkpoints: &[TaskResumeCheckpoint],
    tick: u64,
) -> Result<(), TaskResumeError> {
    let mut buf = String::new();
    let _ = writeln!(buf, "schema={TASK_RESUME_SCHEMA_VERSION}");
    for cp in checkpoints {
        let _ = writeln!(
            buf,
            "CP|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            cp.checkpoint_id,
            cp.project_id,
            cp.workspace_id,
            cp.space_id,
            cp.workspace_scope,
            cp.app_id,
            cp.compatible_app_version,
            cp.saved_tick,
            escape_field(&cp.last_activity)
        );
        for d in &cp.documents {
            let sel_s = d
                .selection_start
                .map(|(l, c)| format!("{l}:{c}"))
                .unwrap_or_else(|| "-".into());
            let sel_e = d
                .selection_end
                .map(|(l, c)| format!("{l}:{c}"))
                .unwrap_or_else(|| "-".into());
            let draft = match &d.draft_handle {
                Some(h) => format!(
                    "{},{},{},{},{},{}",
                    h.handle_id,
                    h.storage_path,
                    hex_encode_digest(&h.draft_sha256),
                    h.saved_tick,
                    h.byte_len,
                    if h.protected { 1 } else { 0 }
                ),
                None => "-".into(),
            };
            let _ = writeln!(
                buf,
                "DOC|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                d.doc_id,
                d.canonical_path,
                d.inode_hint,
                d.revision,
                hex_encode_digest(&d.content_sha256),
                d.cursor_line,
                d.cursor_col,
                sel_s,
                sel_e,
                d.scroll_top,
                d.scroll_left,
                draft
            );
        }
        for w in &cp.windows {
            let _ = writeln!(
                buf,
                "WIN|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                w.window_id,
                escape_field(&w.title),
                w.rect.x,
                w.rect.y,
                w.rect.width,
                w.rect.height,
                w.monitor_id,
                if w.focused { 1 } else { 0 },
                w.keyboard_focus_index
            );
        }
        for t in &cp.terminal_history {
            let _ = writeln!(
                buf,
                "TERM|{}|{}|{}|{}",
                escape_field(&t.command_text),
                t.cwd,
                t.exit_code,
                t.recorded_tick
            );
        }
    }
    write_fs_file(fs, TreeRef::Live, path, buf.as_bytes(), tick)?;
    Ok(())
}

/// Reloads persisted opt-in task resume checkpoints from an ordinary `RusticFs<D>` file after
/// unmount/remount reboot simulation (guaranteeing `executable = false` on all terminal lines).
pub fn reload_checkpoints_from_fs<D: BlockDevice>(
    fs: &RusticFs<D>,
    path: &str,
) -> Result<Vec<TaskResumeCheckpoint>, TaskResumeError> {
    let raw = read_fs_file(fs, TreeRef::Live, path)?;
    let text = String::from_utf8(raw)
        .map_err(|_| TaskResumeError::SerializationError("non-utf8 checkpoint file".into()))?;
    let mut lines = text.lines();
    let header = lines
        .next()
        .ok_or_else(|| TaskResumeError::SerializationError("empty checkpoint file".into()))?;
    if header.trim() != format!("schema={TASK_RESUME_SCHEMA_VERSION}") {
        return Err(TaskResumeError::InvalidSchemaVersion);
    }

    let mut out: Vec<TaskResumeCheckpoint> = Vec::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('|').collect();
        match parts.first().copied() {
            Some("CP") if parts.len() == 10 => {
                let app_id = parts[6].to_string();
                let ver = parts[7].to_string();
                out.push(TaskResumeCheckpoint {
                    schema_version: TASK_RESUME_SCHEMA_VERSION.to_string(),
                    checkpoint_id: parse_u64(parts[1])?,
                    project_id: parts[2].to_string(),
                    workspace_id: parts[3].to_string(),
                    space_id: parts[4].to_string(),
                    workspace_scope: parts[5].to_string(),
                    app_id: app_id.clone(),
                    compatible_app_version: ver.clone(),
                    capabilities: AppResumeCapabilities::full_editor(app_id, ver),
                    documents: Vec::new(),
                    windows: Vec::new(),
                    terminal_history: Vec::new(),
                    saved_tick: parse_u64(parts[8])?,
                    last_activity: unescape_field(parts[9]),
                    changes_since_leaving: Vec::new(),
                    stale_evidence_flags: Vec::new(),
                    blockers: Vec::new(),
                    opt_in_confirmed: true,
                });
            }
            Some("DOC") if parts.len() == 13 => {
                let cp = out
                    .last_mut()
                    .ok_or_else(|| TaskResumeError::SerializationError("DOC before CP".into()))?;
                let draft_handle = if parts[12] == "-" {
                    None
                } else {
                    let dp: Vec<&str> = parts[12].split(',').collect();
                    if dp.len() != 6 {
                        return Err(TaskResumeError::SerializationError(
                            "malformed draft handle".into(),
                        ));
                    }
                    Some(DraftStorageHandle {
                        handle_id: dp[0].to_string(),
                        app_id: cp.app_id.clone(),
                        owner_project_id: cp.project_id.clone(),
                        storage_path: dp[1].to_string(),
                        draft_sha256: parse_hex32(dp[2])?,
                        saved_tick: parse_u64(dp[3])?,
                        byte_len: parse_u64(dp[4])?,
                        protected: dp[5] == "1",
                    })
                };
                cp.documents.push(DocumentResumeState {
                    doc_id: parts[1].to_string(),
                    canonical_path: parts[2].to_string(),
                    inode_hint: parse_u64(parts[3])?,
                    revision: parse_u64(parts[4])?,
                    content_sha256: parse_hex32(parts[5])?,
                    cursor_line: parse_u32(parts[6])?,
                    cursor_col: parse_u32(parts[7])?,
                    selection_start: parse_opt_pair(parts[8])?,
                    selection_end: parse_opt_pair(parts[9])?,
                    scroll_top: parse_u32(parts[10])?,
                    scroll_left: parse_u32(parts[11])?,
                    draft_handle,
                });
            }
            Some("WIN") if parts.len() == 10 => {
                let cp = out
                    .last_mut()
                    .ok_or_else(|| TaskResumeError::SerializationError("WIN before CP".into()))?;
                cp.windows.push(WindowPlacement {
                    window_id: parts[1].to_string(),
                    title: unescape_field(parts[2]),
                    rect: WindowRect::new(
                        parse_i32(parts[3])?,
                        parse_i32(parts[4])?,
                        parse_u32(parts[5])?,
                        parse_u32(parts[6])?,
                    ),
                    monitor_id: parts[7].to_string(),
                    focused: parts[8] == "1",
                    keyboard_focus_index: parse_u64(parts[9])? as usize,
                });
            }
            Some("TERM") if parts.len() == 5 => {
                let cp = out
                    .last_mut()
                    .ok_or_else(|| TaskResumeError::SerializationError("TERM before CP".into()))?;
                cp.terminal_history.push(InertTerminalLine::new(
                    unescape_field(parts[1]),
                    parts[2],
                    parse_i32(parts[3])?,
                    parse_u64(parts[4])?,
                ));
            }
            _ => {
                return Err(TaskResumeError::SerializationError(
                    "unrecognized checkpoint record".into(),
                ));
            }
        }
    }
    Ok(out)
}

fn escape_field(raw: &str) -> String {
    raw.replace('|', "/").replace('\n', " ").replace('\r', "")
}

fn unescape_field(raw: &str) -> String {
    raw.to_string()
}

fn parse_u64(raw: &str) -> Result<u64, TaskResumeError> {
    raw.parse::<u64>()
        .map_err(|_| TaskResumeError::SerializationError(format!("invalid u64: {raw}")))
}

fn parse_u32(raw: &str) -> Result<u32, TaskResumeError> {
    raw.parse::<u32>()
        .map_err(|_| TaskResumeError::SerializationError(format!("invalid u32: {raw}")))
}

fn parse_i32(raw: &str) -> Result<i32, TaskResumeError> {
    raw.parse::<i32>()
        .map_err(|_| TaskResumeError::SerializationError(format!("invalid i32: {raw}")))
}

fn parse_opt_pair(raw: &str) -> Result<Option<(u32, u32)>, TaskResumeError> {
    if raw == "-" {
        return Ok(None);
    }
    let (a, b) = raw
        .split_once(':')
        .ok_or_else(|| TaskResumeError::SerializationError("invalid selection pair".into()))?;
    Ok(Some((parse_u32(a)?, parse_u32(b)?)))
}

fn parse_hex32(raw: &str) -> Result<[u8; 32], TaskResumeError> {
    if raw.len() != 64 {
        return Err(TaskResumeError::SerializationError(
            "invalid sha256 hex len".into(),
        ));
    }
    let mut out = [0u8; 32];
    let bytes = raw.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, TaskResumeError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(TaskResumeError::SerializationError(
            "invalid hex digit".into(),
        )),
    }
}
