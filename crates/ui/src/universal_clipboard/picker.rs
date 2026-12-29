// SPDX-License-Identifier: Apache-2.0
//! Keyboard-accessible [`ClipboardTransformPicker`] with diff preview, strict secret exclusion,
//! separate authorization for remote/database-writing transforms, and target-change revalidation.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::sensitivity::{redact_for_audit, wipe_string_buffer};
use super::store::{PeerGrant, UniversalClipboard, is_remote_destination, verify_space_boundary};
use super::table::convert_representation;
use super::{ClipboardError, ClipboardRepresentation, MAX_CLIPBOARD_ITEM_BYTES, SpaceId};

/// Execution location for a clipboard transformation handler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransformDestination {
    Local,
    Remote { endpoint_id: String },
}

/// Optional deterministic or external transformation callback type (for registered handlers
/// such as OCR, translation, or code conversion in host/service fixtures).
pub type TransformHandlerFn = fn(&str) -> Result<String, ClipboardError>;

/// Descriptor for an optional registered clipboard transformation handler.
///
/// Remote processing (`TransformDestination::Remote`) and database writes (`writes_database`)
/// MUST ALWAYS set `requires_separate_auth = true` (validated fail-closed at registration and
/// invocation time).
#[derive(Clone, Debug)]
pub struct TransformHandlerDesc {
    pub handler_id: String,
    pub label: String,
    pub provider_id: String,
    pub input_kind: ClipboardRepresentation,
    pub output_kind: ClipboardRepresentation,
    pub destination: TransformDestination,
    pub confidence_pct: u8,
    pub requires_separate_auth: bool,
    pub writes_database: bool,
    pub transform_fn: TransformHandlerFn,
}

impl TransformHandlerDesc {
    /// Validates descriptor invariants fail-closed.
    pub fn validate(&self) -> Result<(), ClipboardError> {
        if self.handler_id.trim().is_empty()
            || self.label.trim().is_empty()
            || self.provider_id.trim().is_empty()
            || self.confidence_pct > 100
        {
            return Err(ClipboardError::InvalidHandlerDescriptor);
        }
        if let TransformDestination::Remote { endpoint_id } = &self.destination
            && endpoint_id.trim().is_empty()
        {
            return Err(ClipboardError::InvalidHandlerDescriptor);
        }
        // Fail-closed: remote processing or database writes ALWAYS require separate auth.
        if (is_remote_destination(&self.destination) || self.writes_database)
            && !self.requires_separate_auth
        {
            return Err(ClipboardError::SeparateAuthorizationRequired);
        }
        Ok(())
    }
}

/// Explicit per-entry cross-space paste approval (`Space A -> Space B`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossSpaceApproval {
    pub approval_id: String,
    pub entry_id: u64,
    pub from_space_id: SpaceId,
    pub to_space_id: SpaceId,
    pub expires_tick: u64,
    pub revoked: bool,
}

/// Explicit separate authorization required for remote transforms or database-writing handlers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeparateTransformAuth {
    pub auth_id: String,
    pub handler_id: String,
    pub entry_id: u64,
    pub destination: TransformDestination,
    pub allow_database_write: bool,
    pub expires_tick: u64,
    pub revoked: bool,
}

impl SeparateTransformAuth {
    fn validate(
        &self,
        handler_id: &str,
        entry_id: u64,
        destination: &TransformDestination,
        writes_database: bool,
        now_tick: u64,
    ) -> Result<(), ClipboardError> {
        if self.revoked || now_tick >= self.expires_tick {
            return Err(if is_remote_destination(destination) {
                ClipboardError::StaleRemoteGrant
            } else {
                ClipboardError::SeparateAuthorizationRequired
            });
        }
        if self.handler_id != handler_id
            || self.entry_id != entry_id
            || &self.destination != destination
            || (writes_database && !self.allow_database_write)
        {
            return Err(ClipboardError::SeparateAuthorizationRequired);
        }
        Ok(())
    }
}

/// Destination context bound to a transform preview and re-checked before [`ClipboardTransformPicker::commit_paste`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasteTarget {
    pub app_id: String,
    pub space_id: SpaceId,
    pub remote_peer_id: Option<String>,
}

/// Single keyboard-selectable transformation option listed in [`ClipboardTransformPicker`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransformOption {
    pub index: usize,
    pub handler_id: String,
    pub label: String,
    pub provider_id: String,
    pub source_kind: ClipboardRepresentation,
    pub target_kind: ClipboardRepresentation,
    pub destination: TransformDestination,
    pub confidence_pct: u8,
    pub requires_separate_auth: bool,
    pub writes_database: bool,
    pub is_builtin: bool,
}

/// Frozen diff preview bound to a specific entry, target app/space/peer, and preview generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransformPreview {
    pub entry_id: u64,
    pub handler_id: String,
    pub source_kind: ClipboardRepresentation,
    pub target_kind: ClipboardRepresentation,
    pub original_snippet: String,
    pub transformed_output: String,
    pub diff_summary: String,
    pub destination: TransformDestination,
    pub provider_id: String,
    pub confidence_pct: u8,
    pub requires_separate_auth: bool,
    pub writes_database: bool,
    pub target_app: String,
    pub target_space_id: SpaceId,
    pub target_remote_peer: Option<String>,
    pub preview_generation: u64,
}

impl TransformPreview {
    fn wipe(&mut self) {
        wipe_string_buffer(&mut self.original_snippet);
        wipe_string_buffer(&mut self.transformed_output);
        wipe_string_buffer(&mut self.diff_summary);
    }
}

/// Output delivered to the destination application after target-change revalidation succeeds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommittedPaste {
    pub entry_id: u64,
    pub handler_id: String,
    pub representation: ClipboardRepresentation,
    pub payload: String,
    pub target_app: String,
    pub target_space_id: SpaceId,
    pub target_remote_peer: Option<String>,
    pub content_as_data_only: bool,
}

/// Keyboard-accessible transformation picker and preview controller (`#269`).
#[derive(Clone, Debug)]
pub struct ClipboardTransformPicker {
    entry_id: u64,
    options: Vec<TransformOption>,
    selected_index: usize,
    active_preview: Option<TransformPreview>,
    preview_generation: u64,
}

impl ClipboardTransformPicker {
    /// Opens the keyboard transformation picker for the active clipboard entry.
    ///
    /// - Rejects `Secret` / `ProtectedInput` entries (`SecretExcludedFromTransform`).
    /// - Enforces per-space boundary (`SpaceBoundaryDenied` without matching [`CrossSpaceApproval`]).
    /// - Lists built-in deterministic offline conversions first, followed by matching registered
    ///   handlers with explicit provider, local/remote destination, confidence, and auth flags.
    pub fn open_for_active(
        clipboard: &UniversalClipboard,
        target: &PasteTarget,
        cross_space: Option<&CrossSpaceApproval>,
        now_tick: u64,
    ) -> Result<Self, ClipboardError> {
        let entry = clipboard
            .active_entry(now_tick)
            .ok_or(ClipboardError::EmptyClipboard)?;
        if entry.sensitivity.is_excluded_secret() || entry.excluded_from_history {
            return Err(ClipboardError::SecretExcludedFromTransform);
        }
        verify_space_boundary(entry, &target.space_id, cross_space, now_tick)?;

        let primary = entry.primary().ok_or(ClipboardError::EmptyClipboard)?;
        let mut options = Vec::new();

        // 1. Built-in deterministic local converters (0% AI, always offline).
        if primary.kind.is_tabular_convertible() {
            for target_kind in [
                ClipboardRepresentation::PlainText,
                ClipboardRepresentation::Markdown,
                ClipboardRepresentation::HtmlTable,
                ClipboardRepresentation::Json,
                ClipboardRepresentation::TabularCsv,
            ] {
                if target_kind == primary.kind {
                    continue;
                }
                let idx = options.len();
                options.push(TransformOption {
                    index: idx,
                    handler_id: format!(
                        "builtin.{}_to_{}",
                        primary.kind.as_str(),
                        target_kind.as_str()
                    ),
                    label: format!("Paste as {}", target_kind.label()),
                    provider_id: String::from("rusticos.clipboard.builtin"),
                    source_kind: primary.kind,
                    target_kind,
                    destination: TransformDestination::Local,
                    confidence_pct: 100,
                    requires_separate_auth: false,
                    writes_database: false,
                    is_builtin: true,
                });
            }
        }

        // 2. Matching registered transformation handlers (OCR, translation, code conversion, etc.).
        for handler in clipboard.registered_handlers() {
            if entry.representation(handler.input_kind).is_some() {
                let idx = options.len();
                options.push(TransformOption {
                    index: idx,
                    handler_id: handler.handler_id.clone(),
                    label: handler.label.clone(),
                    provider_id: handler.provider_id.clone(),
                    source_kind: handler.input_kind,
                    target_kind: handler.output_kind,
                    destination: handler.destination.clone(),
                    confidence_pct: handler.confidence_pct,
                    requires_separate_auth: handler.requires_separate_auth
                        || is_remote_destination(&handler.destination)
                        || handler.writes_database,
                    writes_database: handler.writes_database,
                    is_builtin: false,
                });
            }
        }

        Ok(Self {
            entry_id: entry.entry_id,
            options,
            selected_index: 0,
            active_preview: None,
            preview_generation: 0,
        })
    }

    /// Returns all available transformation options in keyboard index order.
    pub fn options(&self) -> &[TransformOption] {
        &self.options
    }

    /// Returns the currently highlighted keyboard option index.
    pub const fn selected_index(&self) -> usize {
        self.selected_index
    }

    /// Returns the currently highlighted transformation option, if any.
    pub fn selected_option(&self) -> Option<&TransformOption> {
        self.options.get(self.selected_index)
    }

    /// Moves keyboard selection down (wrapping around).
    pub fn select_next(&mut self) {
        if !self.options.is_empty() {
            self.selected_index = (self.selected_index + 1) % self.options.len();
        }
    }

    /// Moves keyboard selection up (wrapping around).
    pub fn select_prev(&mut self) {
        if !self.options.is_empty() {
            self.selected_index = if self.selected_index == 0 {
                self.options.len() - 1
            } else {
                self.selected_index - 1
            };
        }
    }

    /// Selects a specific keyboard option index directly (returns `false` if out of range).
    pub fn select_index(&mut self, idx: usize) -> bool {
        if idx < self.options.len() {
            self.selected_index = idx;
            true
        } else {
            false
        }
    }

    /// Selects the first option matching `target_kind` (returns `false` if unavailable).
    pub fn select_target_kind(&mut self, target_kind: ClipboardRepresentation) -> bool {
        if let Some(pos) = self
            .options
            .iter()
            .position(|o| o.target_kind == target_kind)
        {
            self.selected_index = pos;
            true
        } else {
            false
        }
    }

    /// Selects an option by `handler_id` (returns `false` if unavailable).
    pub fn select_handler(&mut self, handler_id: &str) -> bool {
        if let Some(pos) = self.options.iter().position(|o| o.handler_id == handler_id) {
            self.selected_index = pos;
            true
        } else {
            false
        }
    }

    /// Returns the currently staged [`TransformPreview`], if any.
    pub fn active_preview(&self) -> Option<&TransformPreview> {
        self.active_preview.as_ref()
    }

    /// Generates and stages a [`TransformPreview`] bound to `target` for the selected option.
    ///
    /// Enforces secret exclusion, space boundaries, and separate authorization for remote or
    /// database-writing handlers before executing any transformation.
    pub fn preview(
        &mut self,
        clipboard: &UniversalClipboard,
        target: &PasteTarget,
        separate_auth: Option<&SeparateTransformAuth>,
        cross_space: Option<&CrossSpaceApproval>,
        now_tick: u64,
    ) -> Result<&TransformPreview, ClipboardError> {
        let opt = self
            .options
            .get(self.selected_index)
            .cloned()
            .ok_or(ClipboardError::UnsupportedConversion)?;

        let entry = clipboard
            .active_entry(now_tick)
            .ok_or(ClipboardError::EmptyClipboard)?;
        if entry.entry_id != self.entry_id {
            return Err(ClipboardError::TargetChangedRevalidationRequired);
        }
        if entry.sensitivity.is_excluded_secret() || entry.excluded_from_history {
            return Err(ClipboardError::SecretExcludedFromTransform);
        }
        verify_space_boundary(entry, &target.space_id, cross_space, now_tick)?;

        let needs_sep_auth = opt.requires_separate_auth
            || is_remote_destination(&opt.destination)
            || opt.writes_database;
        if needs_sep_auth {
            let auth = separate_auth.ok_or(ClipboardError::SeparateAuthorizationRequired)?;
            auth.validate(
                &opt.handler_id,
                entry.entry_id,
                &opt.destination,
                opt.writes_database,
                now_tick,
            )?;
        }

        let source_rep = entry
            .representation(opt.source_kind)
            .ok_or(ClipboardError::UnsupportedConversion)?;

        let transformed = if opt.is_builtin {
            convert_representation(&source_rep.payload, opt.source_kind, opt.target_kind)?
        } else {
            let handler = clipboard
                .registered_handlers()
                .iter()
                .find(|h| h.handler_id == opt.handler_id)
                .ok_or(ClipboardError::UnsupportedConversion)?;
            let out = (handler.transform_fn)(&source_rep.payload)?;
            if out.len() > MAX_CLIPBOARD_ITEM_BYTES {
                return Err(ClipboardError::OversizedInput);
            }
            out
        };

        let orig_lines = source_rep.payload.lines().count();
        let new_lines = transformed.lines().count();
        let diff_summary = format!(
            "{} -> {} ({} B / {} lines -> {} B / {} lines; provider={}; confidence={}%)",
            opt.source_kind.as_str(),
            opt.target_kind.as_str(),
            source_rep.payload.len(),
            orig_lines,
            transformed.len(),
            new_lines,
            opt.provider_id,
            opt.confidence_pct
        );

        if let Some(mut old) = self.active_preview.take() {
            old.wipe();
        }
        self.preview_generation = self.preview_generation.saturating_add(1);
        let preview = TransformPreview {
            entry_id: entry.entry_id,
            handler_id: opt.handler_id,
            source_kind: opt.source_kind,
            target_kind: opt.target_kind,
            original_snippet: redact_for_audit(&source_rep.payload, entry.sensitivity, 80),
            transformed_output: transformed,
            diff_summary,
            destination: opt.destination,
            provider_id: opt.provider_id,
            confidence_pct: opt.confidence_pct,
            requires_separate_auth: needs_sep_auth,
            writes_database: opt.writes_database,
            target_app: target.app_id.clone(),
            target_space_id: target.space_id.clone(),
            target_remote_peer: target.remote_peer_id.clone(),
            preview_generation: self.preview_generation,
        };
        self.active_preview = Some(preview);
        self.active_preview
            .as_ref()
            .ok_or(ClipboardError::NoActivePreview)
    }

    /// Commits the staged preview to `live_target` after strict post-preview revalidation.
    ///
    /// - If `live_target` changed app, space, or remote peer after [`Self::preview`], wipes the
    ///   stale preview and returns [`ClipboardError::TargetChangedRevalidationRequired`] while
    ///   preserving the original clipboard entry intact.
    /// - Re-validates entry liveness, cross-space approval, separate transform auth, and live
    ///   [`PeerGrant`] (for remote peer targets), failing closed on revocation or expiry.
    pub fn commit_paste(
        &mut self,
        clipboard: &UniversalClipboard,
        live_target: &PasteTarget,
        live_separate_auth: Option<&SeparateTransformAuth>,
        live_cross_space: Option<&CrossSpaceApproval>,
        live_peer_grant: Option<&PeerGrant>,
        now_tick: u64,
    ) -> Result<CommittedPaste, ClipboardError> {
        let Some(preview) = self.active_preview.as_ref() else {
            return Err(ClipboardError::NoActivePreview);
        };

        // 1. Target-change revalidation: app, space, or remote peer changed since preview!
        if live_target.app_id != preview.target_app
            || live_target.space_id != preview.target_space_id
            || live_target.remote_peer_id != preview.target_remote_peer
        {
            self.cancel();
            return Err(ClipboardError::TargetChangedRevalidationRequired);
        }

        // 2. Entry liveness and non-secret check.
        let entry = clipboard
            .active_entry(now_tick)
            .ok_or(ClipboardError::EmptyClipboard)?;
        if entry.entry_id != preview.entry_id {
            self.cancel();
            return Err(ClipboardError::TargetChangedRevalidationRequired);
        }
        if entry.sensitivity.is_excluded_secret() {
            self.cancel();
            return Err(ClipboardError::SecretExcludedFromTransform);
        }

        // 3. Space boundary re-check at commit time.
        verify_space_boundary(entry, &live_target.space_id, live_cross_space, now_tick)?;

        // 4. Separate transform authorization re-check (remote or DB-writing handlers).
        if preview.requires_separate_auth
            || is_remote_destination(&preview.destination)
            || preview.writes_database
        {
            let auth = live_separate_auth.ok_or(ClipboardError::SeparateAuthorizationRequired)?;
            auth.validate(
                &preview.handler_id,
                preview.entry_id,
                &preview.destination,
                preview.writes_database,
                now_tick,
            )?;
        }

        // 5. Remote peer live grant re-check (if pasting into a remote peer).
        if let Some(peer_id) = live_target.remote_peer_id.as_deref() {
            let grant = live_peer_grant.ok_or(ClipboardError::StaleRemoteGrant)?;
            grant.validate_live(peer_id, &entry.origin_space_id, now_tick)?;
        }

        let mut committed_preview = self
            .active_preview
            .take()
            .ok_or(ClipboardError::NoActivePreview)?;
        let result = CommittedPaste {
            entry_id: committed_preview.entry_id,
            handler_id: committed_preview.handler_id.clone(),
            representation: committed_preview.target_kind,
            payload: core::mem::take(&mut committed_preview.transformed_output),
            target_app: committed_preview.target_app.clone(),
            target_space_id: committed_preview.target_space_id.clone(),
            target_remote_peer: committed_preview.target_remote_peer.clone(),
            content_as_data_only: true,
        };
        committed_preview.wipe();
        Ok(result)
    }

    /// Cancels and wipes any staged preview while preserving the original clipboard entry intact.
    pub fn cancel(&mut self) {
        if let Some(mut preview) = self.active_preview.take() {
            preview.wipe();
        }
    }
}
