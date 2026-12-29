// SPDX-License-Identifier: Apache-2.0
//! Minimal-payload `ObjectOffer` adapters (`#255`): `EditorSelectionAdapter`, `DiagnosticAdapter`,
//! bounded `FolderPreviewAdapter`, and `TwoDocComparisonAdapter`.
//!
//! Every adapter strictly strips neighboring paragraphs, hidden table columns, inline comments,
//! internal environment dumps, adjacent paths, and non-selected metadata BEFORE constructing the
//! frozen [`ObjectOffer`].

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_rbus::{ActionMask, normalize_workspace_path};

use crate::continuum_privacy::is_hard_excluded_path;
use crate::living_objects::{ContentType, ScopedObject};

use super::{
    DEFAULT_FOLDER_MAX_ENTRIES, MAX_FOLDER_ENTRIES_HARD_CAP, MAX_OFFER_BYTES, NewObjectOfferParams,
    ObjectOffer, OfferDestination, OfferError, OfferMode, OfferRepresentation,
};

/// Single paragraph in an editor document with separate comments and hidden metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditorParagraph {
    pub id: String,
    pub text: String,
    pub comments: Vec<String>,
    pub hidden_metadata: Vec<(String, String)>,
}

/// Editor document passed to [`EditorSelectionAdapter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditorDocument {
    pub source_app: String,
    pub path: String,
    pub revision: String,
    pub paragraphs: Vec<EditorParagraph>,
}

/// Column definition inside a [`TableDocument`]; `hidden == true` columns are strictly stripped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableColumn {
    pub name: String,
    pub hidden: bool,
}

/// Spreadsheet/table document with explicit hidden columns and row comments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableDocument {
    pub source_app: String,
    pub path: String,
    pub revision: String,
    pub columns: Vec<TableColumn>,
    pub rows: Vec<Vec<String>>,
    pub row_comments: Vec<Option<String>>,
}

/// Adapter building frozen minimal offers strictly from user-selected text or table cells.
pub struct EditorSelectionAdapter;

impl EditorSelectionAdapter {
    /// Serializes ONLY the selected paragraph indices (and optional char range inside a single
    /// selected paragraph), strictly omitting neighboring paragraphs, comments, and hidden metadata.
    #[allow(clippy::too_many_arguments)]
    pub fn build_text_offer(
        offer_id: u64,
        doc: &EditorDocument,
        selected_indices: &[usize],
        purpose: impl Into<String>,
        recipient: impl Into<String>,
        destination: OfferDestination,
        created_tick: u64,
        expires_tick: u64,
        max_bytes: usize,
        allow_write_patch: bool,
    ) -> Result<ObjectOffer, OfferError> {
        if selected_indices.is_empty() {
            return Err(OfferError::InvalidSelection);
        }
        let mut selected_lines = Vec::with_capacity(selected_indices.len());
        let mut omitted_comments = 0usize;
        let mut omitted_meta = 0usize;

        for &idx in selected_indices {
            let para = doc
                .paragraphs
                .get(idx)
                .ok_or(OfferError::InvalidSelection)?;
            selected_lines.push(para.text.as_str());
            omitted_comments = omitted_comments.saturating_add(para.comments.len());
            omitted_meta = omitted_meta.saturating_add(para.hidden_metadata.len());
        }
        let omitted_paragraphs = doc.paragraphs.len().saturating_sub(selected_indices.len());
        let frozen_payload = selected_lines.join("\n");

        let mut stripped_omissions = Vec::new();
        if omitted_paragraphs > 0 {
            stripped_omissions.push(format!(
                "neighboring_paragraphs_omitted={omitted_paragraphs}"
            ));
        }
        if omitted_comments > 0 {
            stripped_omissions.push(format!("comments_omitted={omitted_comments}"));
        }
        if omitted_meta > 0 {
            stripped_omissions.push(format!("hidden_metadata_omitted={omitted_meta}"));
        }

        let allowed_ops = if allow_write_patch {
            ActionMask::READ | ActionMask::WRITE
        } else {
            ActionMask::READ
        };

        ObjectOffer::new(NewObjectOfferParams {
            offer_id,
            source_app: doc.source_app.clone(),
            source_path: doc.path.clone(),
            source_revision: doc.revision.clone(),
            representation: OfferRepresentation::SelectedText,
            purpose: purpose.into(),
            recipient: recipient.into(),
            destination,
            created_tick,
            expires_tick,
            max_bytes: max_bytes.min(MAX_OFFER_BYTES),
            allowed_ops,
            mode: OfferMode::FrozenReadOnly,
            explicit_live_opt_in: false,
            explicit_recursive_opt_in: false,
            frozen_payload,
            stripped_omissions,
        })
    }

    /// Serializes ONLY non-hidden selected columns and selected rows, strictly stripping
    /// hidden columns, unselected rows, and row comments.
    #[allow(clippy::too_many_arguments)]
    pub fn build_table_offer(
        offer_id: u64,
        table: &TableDocument,
        selected_rows: &[usize],
        selected_cols: &[usize],
        purpose: impl Into<String>,
        recipient: impl Into<String>,
        destination: OfferDestination,
        created_tick: u64,
        expires_tick: u64,
        max_bytes: usize,
    ) -> Result<ObjectOffer, OfferError> {
        if selected_rows.is_empty() || selected_cols.is_empty() {
            return Err(OfferError::InvalidSelection);
        }

        let mut visible_cols = Vec::new();
        let mut hidden_cols_stripped = 0usize;
        for &c_idx in selected_cols {
            let col = table
                .columns
                .get(c_idx)
                .ok_or(OfferError::InvalidSelection)?;
            if col.hidden {
                hidden_cols_stripped += 1;
            } else {
                visible_cols.push((c_idx, col.name.as_str()));
            }
        }
        let unselected_hidden = table
            .columns
            .iter()
            .enumerate()
            .filter(|(idx, c)| c.hidden && !selected_cols.contains(idx))
            .count();
        hidden_cols_stripped = hidden_cols_stripped.saturating_add(unselected_hidden);

        if visible_cols.is_empty() {
            return Err(OfferError::InvalidSelection);
        }

        let mut payload = String::new();
        let header: Vec<&str> = visible_cols.iter().map(|(_, n)| *n).collect();
        payload.push_str(&header.join(","));
        payload.push('\n');

        let mut comments_stripped = 0usize;
        for &r_idx in selected_rows {
            let row = table.rows.get(r_idx).ok_or(OfferError::InvalidSelection)?;
            if table
                .row_comments
                .get(r_idx)
                .and_then(|c| c.as_ref())
                .is_some()
            {
                comments_stripped += 1;
            }
            let cells: Vec<&str> = visible_cols
                .iter()
                .map(|(c_idx, _)| row.get(*c_idx).map_or("", String::as_str))
                .collect();
            payload.push_str(&cells.join(","));
            payload.push('\n');
        }

        let unselected_rows = table.rows.len().saturating_sub(selected_rows.len());
        let mut stripped_omissions = Vec::new();
        if hidden_cols_stripped > 0 {
            stripped_omissions.push(format!("hidden_columns_omitted={hidden_cols_stripped}"));
        }
        if unselected_rows > 0 {
            stripped_omissions.push(format!("unselected_rows_omitted={unselected_rows}"));
        }
        if comments_stripped > 0 {
            stripped_omissions.push(format!("row_comments_omitted={comments_stripped}"));
        }

        ObjectOffer::new(NewObjectOfferParams {
            offer_id,
            source_app: table.source_app.clone(),
            source_path: table.path.clone(),
            source_revision: table.revision.clone(),
            representation: OfferRepresentation::SelectedTable,
            purpose: purpose.into(),
            recipient: recipient.into(),
            destination,
            created_tick,
            expires_tick,
            max_bytes: max_bytes.min(MAX_OFFER_BYTES),
            allowed_ops: ActionMask::READ,
            mode: OfferMode::FrozenReadOnly,
            explicit_live_opt_in: false,
            explicit_recursive_opt_in: false,
            frozen_payload: payload,
            stripped_omissions,
        })
    }
}

/// Single compiler/linter/runtime diagnostic entry with optional private env fields that are stripped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiagnosticItem {
    pub severity: String,
    pub code: String,
    pub line: usize,
    pub message: String,
    pub internal_env_dump: Option<String>,
}

/// Input bundle for [`DiagnosticAdapter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiagnosticInput {
    pub source_app: String,
    pub path: String,
    pub revision: String,
    pub tool_name: String,
    pub items: Vec<DiagnosticItem>,
}

/// Adapter building bounded frozen diagnostic snapshots while stripping internal env dumps.
pub struct DiagnosticAdapter;

impl DiagnosticAdapter {
    #[allow(clippy::too_many_arguments)]
    pub fn build_offer(
        offer_id: u64,
        input: &DiagnosticInput,
        purpose: impl Into<String>,
        recipient: impl Into<String>,
        destination: OfferDestination,
        created_tick: u64,
        expires_tick: u64,
        max_bytes: usize,
    ) -> Result<ObjectOffer, OfferError> {
        let mut payload = String::new();
        let _ = writeln!(payload, "tool={}", input.tool_name);
        let mut env_stripped = 0usize;
        for item in &input.items {
            if item.internal_env_dump.is_some() {
                env_stripped += 1;
            }
            let _ = writeln!(
                payload,
                "[{}] {}:L{} {}",
                item.severity, item.code, item.line, item.message
            );
        }

        let mut stripped_omissions = Vec::new();
        if env_stripped > 0 {
            stripped_omissions.push(format!("internal_env_dumps_omitted={env_stripped}"));
        }

        ObjectOffer::new(NewObjectOfferParams {
            offer_id,
            source_app: input.source_app.clone(),
            source_path: input.path.clone(),
            source_revision: input.revision.clone(),
            representation: OfferRepresentation::DiagnosticSnapshot,
            purpose: purpose.into(),
            recipient: recipient.into(),
            destination,
            created_tick,
            expires_tick,
            max_bytes: max_bytes.min(MAX_OFFER_BYTES),
            allowed_ops: ActionMask::READ,
            mode: OfferMode::FrozenReadOnly,
            explicit_live_opt_in: false,
            explicit_recursive_opt_in: false,
            frozen_payload: payload,
            stripped_omissions,
        })
    }
}

/// Metadata-only directory entry consumed by [`FolderPreviewAdapter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderEntry {
    pub path: String,
    pub name: String,
    pub is_dir: bool,
    pub depth: usize,
    pub size_bytes: usize,
    pub content_type: ContentType,
}

/// Configuration for [`FolderPreviewAdapter`], enforcing bounded `max_entries` and explicit
/// recursion opt-in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderAdapterConfig {
    pub source_app: String,
    pub root_path: String,
    pub revision: String,
    pub max_entries: usize,
    pub recursive_opt_in: bool,
}

impl FolderAdapterConfig {
    pub fn flat(
        source_app: impl Into<String>,
        root_path: impl Into<String>,
        revision: impl Into<String>,
    ) -> Self {
        Self {
            source_app: source_app.into(),
            root_path: root_path.into(),
            revision: revision.into(),
            max_entries: DEFAULT_FOLDER_MAX_ENTRIES,
            recursive_opt_in: false,
        }
    }
}

/// Bounded folder preview adapter that NEVER reads file contents, excludes `/vault` and
/// protected paths, caps entries at `max_entries`, and requires explicit opt-in for recursion.
pub struct FolderPreviewAdapter;

impl FolderPreviewAdapter {
    #[allow(clippy::too_many_arguments)]
    pub fn build_offer(
        offer_id: u64,
        config: &FolderAdapterConfig,
        entries: &[FolderEntry],
        purpose: impl Into<String>,
        recipient: impl Into<String>,
        destination: OfferDestination,
        created_tick: u64,
        expires_tick: u64,
        max_bytes: usize,
    ) -> Result<ObjectOffer, OfferError> {
        let cap = config.max_entries.clamp(1, MAX_FOLDER_ENTRIES_HARD_CAP);
        let norm_root =
            normalize_workspace_path(&config.root_path).map_err(|_| OfferError::InvalidPath)?;
        if is_hard_excluded_path(&norm_root).is_some() {
            return Err(OfferError::ProtectedPathExcluded);
        }

        let mut payload = String::new();
        let _ = writeln!(
            payload,
            "folder={} recursive={}",
            norm_root, config.recursive_opt_in
        );
        let mut included = 0usize;
        let mut nested_omitted = 0usize;
        let mut protected_omitted = 0usize;
        let mut truncated_omitted = 0usize;

        for entry in entries {
            if is_hard_excluded_path(&entry.path).is_some() {
                protected_omitted += 1;
                continue;
            }
            if entry.depth > 0 && !config.recursive_opt_in {
                nested_omitted += 1;
                continue;
            }
            if included >= cap {
                truncated_omitted += 1;
                continue;
            }
            let kind = if entry.is_dir { "dir" } else { "file" };
            let _ = writeln!(
                payload,
                "{kind} depth={} name={} mime={} bytes={}",
                entry.depth,
                entry.name,
                entry.content_type.as_mime(),
                entry.size_bytes
            );
            included += 1;
        }

        let mut stripped_omissions = Vec::new();
        if nested_omitted > 0 {
            stripped_omissions.push(format!("nested_entries_omitted={nested_omitted}"));
        }
        if protected_omitted > 0 {
            stripped_omissions.push(format!("protected_entries_omitted={protected_omitted}"));
        }
        if truncated_omitted > 0 {
            stripped_omissions.push(format!("entries_capped_omitted={truncated_omitted}"));
        }

        let mode = if config.recursive_opt_in {
            OfferMode::RecursiveFolder
        } else {
            OfferMode::FrozenReadOnly
        };

        ObjectOffer::new(NewObjectOfferParams {
            offer_id,
            source_app: config.source_app.clone(),
            source_path: norm_root,
            source_revision: config.revision.clone(),
            representation: OfferRepresentation::FolderListing,
            purpose: purpose.into(),
            recipient: recipient.into(),
            destination,
            created_tick,
            expires_tick,
            max_bytes: max_bytes.min(MAX_OFFER_BYTES),
            allowed_ops: ActionMask::READ,
            mode,
            explicit_live_opt_in: false,
            explicit_recursive_opt_in: config.recursive_opt_in,
            frozen_payload: payload,
            stripped_omissions,
        })
    }
}

/// Adapter building a strictly scoped two-document comparison offer from ONLY the two passed
/// [`ScopedObject`] references (never scanning neighboring files in the folder).
pub struct TwoDocComparisonAdapter;

impl TwoDocComparisonAdapter {
    #[allow(clippy::too_many_arguments)]
    pub fn build_offer(
        offer_id: u64,
        source_app: impl Into<String>,
        left: &ScopedObject,
        right: &ScopedObject,
        purpose: impl Into<String>,
        recipient: impl Into<String>,
        destination: OfferDestination,
        created_tick: u64,
        expires_tick: u64,
        max_bytes: usize,
    ) -> Result<ObjectOffer, OfferError> {
        if is_hard_excluded_path(&left.meta.path).is_some()
            || is_hard_excluded_path(&right.meta.path).is_some()
        {
            return Err(OfferError::ProtectedPathExcluded);
        }
        let left_text =
            core::str::from_utf8(&left.bytes).map_err(|_| OfferError::InvalidSelection)?;
        let right_text =
            core::str::from_utf8(&right.bytes).map_err(|_| OfferError::InvalidSelection)?;

        let mut payload = String::new();
        let _ = writeln!(
            payload,
            "=== DOC A: {} (rev={}) ===\n{}\n=== DOC B: {} (rev={}) ===\n{}",
            left.meta.path,
            left.meta.revision_id,
            left_text.trim_end(),
            right.meta.path,
            right.meta.revision_id,
            right_text.trim_end()
        );

        ObjectOffer::new(NewObjectOfferParams {
            offer_id,
            source_app: source_app.into(),
            source_path: left.meta.path.clone(),
            source_revision: format!("{}+{}", left.meta.revision_id, right.meta.revision_id),
            representation: OfferRepresentation::TwoDocComparison,
            purpose: purpose.into(),
            recipient: recipient.into(),
            destination,
            created_tick,
            expires_tick,
            max_bytes: max_bytes.min(MAX_OFFER_BYTES),
            allowed_ops: ActionMask::READ,
            mode: OfferMode::FrozenReadOnly,
            explicit_live_opt_in: false,
            explicit_recursive_opt_in: false,
            frozen_payload: payload,
            stripped_omissions: vec![String::from("sibling_folder_files_never_read=true")],
        })
    }
}
