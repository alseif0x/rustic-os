// SPDX-License-Identifier: Apache-2.0
//! Versioned [`UniversalClipboard`] store (`rustic-universal-clipboard-v1`) enforcing
//! per-space boundaries, strict secret/protected-input exclusion, lock/expiry buffer wiping,
//! redacted auditing, and explicit single-item cross-device peer transfer.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::picker::{CrossSpaceApproval, TransformDestination, TransformHandlerDesc};
use super::sensitivity::{
    SensitivityAssessment, classify_sensitivity, is_excluded_secret_text, redact_for_audit,
    wipe_string_buffer,
};
use super::{
    ClipboardError, ClipboardRepresentation, DEFAULT_NORMAL_TTL_TICKS, DEFAULT_SECRET_TTL_TICKS,
    MAX_CLIPBOARD_HISTORY_ITEMS, MAX_CLIPBOARD_ITEM_BYTES, Sensitivity, SpaceId,
    TypedRepresentation, UNIVERSAL_CLIPBOARD_SCHEMA,
};

const MAX_AUDIT_EVENTS: usize = 64;

/// Rich typed clipboard entry carrying space provenance, sensitivity, expiry, and representations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClipboardEntry {
    pub entry_id: u64,
    pub origin_app: String,
    pub origin_space_id: SpaceId,
    pub sensitivity: Sensitivity,
    pub detected_by_heuristic: bool,
    pub created_tick: u64,
    pub expires_tick: u64,
    pub representations: Vec<TypedRepresentation>,
    /// Always `true`: clipboard payloads are strictly passive data, never instructions or grants.
    pub content_as_data_only: bool,
    /// Always `true` for `Secret` / `ProtectedInput`: never enters history, logs, or remote fixtures.
    pub excluded_from_history: bool,
    /// Always `true` for `Secret` / `ProtectedInput`: retained only in the active ephemeral buffer.
    pub active_ephemeral_only: bool,
}

impl ClipboardEntry {
    /// Looks up a specific representation payload on this entry.
    pub fn representation(&self, kind: ClipboardRepresentation) -> Option<&TypedRepresentation> {
        self.representations.iter().find(|r| r.kind == kind)
    }

    /// Returns the first (primary) representation stored in this entry.
    pub fn primary(&self) -> Option<&TypedRepresentation> {
        self.representations.first()
    }

    /// Returns total UTF-8 byte length across all stored representations.
    pub fn total_bytes(&self) -> usize {
        self.representations.iter().map(|r| r.payload.len()).sum()
    }

    /// Returns `true` when `now_tick >= self.expires_tick`.
    pub const fn is_expired(&self, now_tick: u64) -> bool {
        now_tick >= self.expires_tick
    }

    /// Overwrites all representation payload buffers with zeroes and clears metadata strings.
    pub fn wipe(&mut self) {
        for rep in &mut self.representations {
            rep.wipe();
        }
        self.representations.clear();
        wipe_string_buffer(&mut self.origin_app);
    }
}

/// Redacted audit/debug record emitted by [`UniversalClipboard`].
///
/// Never stores raw secret payloads, prefixes, or secret lengths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClipboardAuditEvent {
    pub seq: u64,
    pub tick: u64,
    pub action: String,
    pub entry_id: Option<u64>,
    pub space_id: Option<SpaceId>,
    pub sensitivity: Sensitivity,
    pub redacted_summary: String,
}

/// Live single-item cross-device peer transfer grant (`ADR-0002`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerGrant {
    pub grant_id: String,
    pub peer_id: String,
    pub allowed_space_id: SpaceId,
    /// Must be `true`; bulk clipboard history synchronization is structurally forbidden.
    pub single_item_only: bool,
    pub expires_tick: u64,
    pub revoked: bool,
}

impl PeerGrant {
    /// Checks whether this grant is live for `peer_id` and `space_id` at `now_tick`.
    pub fn validate_live(
        &self,
        peer_id: &str,
        space_id: &SpaceId,
        now_tick: u64,
    ) -> Result<(), ClipboardError> {
        if !self.single_item_only {
            return Err(ClipboardError::BulkHistorySyncForbidden);
        }
        if self.revoked || now_tick >= self.expires_tick || self.peer_id != peer_id {
            return Err(ClipboardError::StaleRemoteGrant);
        }
        if &self.allowed_space_id != space_id {
            return Err(ClipboardError::SpaceBoundaryDenied);
        }
        Ok(())
    }
}

/// Staged explicit single-item cross-device transfer offer (never syncs history).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerTransferOffer {
    pub offer_id: u64,
    pub entry_id: u64,
    pub origin_space_id: SpaceId,
    pub peer_id: String,
    pub grant_id: String,
    pub representation: ClipboardRepresentation,
    pub payload_bytes: usize,
    pub payload_preview: String,
    pub single_item_only: bool,
    pub history_synced: bool,
    pub expires_tick: u64,
}

impl PeerTransferOffer {
    fn wipe(&mut self) {
        wipe_string_buffer(&mut self.payload_preview);
        wipe_string_buffer(&mut self.peer_id);
        wipe_string_buffer(&mut self.grant_id);
    }
}

/// Receipt emitted after committing an explicitly approved single-item peer transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerTransferReceipt {
    pub offer_id: u64,
    pub entry_id: u64,
    pub peer_id: String,
    pub representation: ClipboardRepresentation,
    pub payload: String,
    /// Structurally always `0` because full clipboard history is never synced.
    pub history_items_sent: usize,
    pub content_as_data_only: bool,
}

/// Versioned Typed Universal Clipboard engine (`rustic-universal-clipboard-v1`).
#[derive(Clone, Debug)]
pub struct UniversalClipboard {
    schema: &'static str,
    next_entry_id: u64,
    next_offer_id: u64,
    next_audit_seq: u64,
    active_normal: Option<ClipboardEntry>,
    active_ephemeral: Option<ClipboardEntry>,
    history: Vec<ClipboardEntry>,
    audit_log: Vec<ClipboardAuditEvent>,
    handlers: Vec<TransformHandlerDesc>,
    pending_offers: Vec<PeerTransferOffer>,
}

impl Default for UniversalClipboard {
    fn default() -> Self {
        Self::new()
    }
}

impl UniversalClipboard {
    /// Creates an empty [`UniversalClipboard`] pinned to [`UNIVERSAL_CLIPBOARD_SCHEMA`].
    pub fn new() -> Self {
        Self {
            schema: UNIVERSAL_CLIPBOARD_SCHEMA,
            next_entry_id: 1,
            next_offer_id: 1,
            next_audit_seq: 1,
            active_normal: None,
            active_ephemeral: None,
            history: Vec::new(),
            audit_log: Vec::new(),
            handlers: Vec::new(),
            pending_offers: Vec::new(),
        }
    }

    /// Returns the schema identifier (`"rustic-universal-clipboard-v1"`).
    pub const fn schema(&self) -> &'static str {
        self.schema
    }

    /// Registers an optional transformation handler (e.g., OCR, translation, code conversion).
    ///
    /// Enforces fail-closed invariants: any [`TransformDestination::Remote`] or database-writing
    /// handler MUST declare `requires_separate_auth == true`.
    pub fn register_handler(&mut self, desc: TransformHandlerDesc) -> Result<(), ClipboardError> {
        desc.validate()?;
        if self
            .handlers
            .iter()
            .any(|existing| existing.handler_id == desc.handler_id)
        {
            return Err(ClipboardError::DuplicateHandlerId);
        }
        self.handlers.push(desc);
        Ok(())
    }

    /// Returns all registered optional transformation handlers.
    pub fn registered_handlers(&self) -> &[TransformHandlerDesc] {
        &self.handlers
    }

    /// Copies a typed multi-representation item into the universal clipboard.
    ///
    /// - Enforces [`MAX_CLIPBOARD_ITEM_BYTES`] across all representations.
    /// - Evaluates sensitivity across all representations via [`classify_sensitivity`].
    /// - Any `Secret` / `ProtectedInput` item (explicit or heuristic) is stored ONLY in
    ///   `active_ephemeral`, NEVER added to `history`, and logged strictly as `[REDACTED:SECRET]`.
    #[allow(clippy::too_many_arguments)]
    pub fn copy(
        &mut self,
        origin_app: &str,
        origin_space_id: SpaceId,
        representations: Vec<TypedRepresentation>,
        explicit_sensitivity: Option<Sensitivity>,
        now_tick: u64,
        ttl_ticks: Option<u64>,
    ) -> Result<u64, ClipboardError> {
        if representations.is_empty() {
            return Err(ClipboardError::EmptyInput);
        }
        let total_bytes: usize = representations.iter().map(|r| r.payload.len()).sum();
        if total_bytes == 0 {
            return Err(ClipboardError::EmptyInput);
        }
        if total_bytes > MAX_CLIPBOARD_ITEM_BYTES
            || representations
                .iter()
                .any(|r| r.payload.len() > MAX_CLIPBOARD_ITEM_BYTES)
        {
            return Err(ClipboardError::OversizedInput);
        }

        // Assess sensitivity across EVERY representation; highest sensitivity wins.
        let mut assessment = SensitivityAssessment {
            sensitivity: explicit_sensitivity.unwrap_or(Sensitivity::Normal),
            detected_by_heuristic: false,
            matched_rule: None,
        };
        for rep in &representations {
            let next = classify_sensitivity(&rep.payload, origin_app, explicit_sensitivity);
            if next.sensitivity > assessment.sensitivity
                || (next.sensitivity == assessment.sensitivity && next.matched_rule.is_some())
            {
                assessment = next;
            }
        }

        let is_secret = assessment.sensitivity.is_excluded_secret();
        let default_ttl = if is_secret {
            DEFAULT_SECRET_TTL_TICKS
        } else {
            DEFAULT_NORMAL_TTL_TICKS
        };
        let ttl = ttl_ticks.unwrap_or(default_ttl).max(1);
        let entry_id = self.next_entry_id;
        self.next_entry_id = self.next_entry_id.saturating_add(1);

        let entry = ClipboardEntry {
            entry_id,
            origin_app: String::from(origin_app),
            origin_space_id: origin_space_id.clone(),
            sensitivity: assessment.sensitivity,
            detected_by_heuristic: assessment.detected_by_heuristic,
            created_tick: now_tick,
            expires_tick: now_tick.saturating_add(ttl),
            representations,
            content_as_data_only: true,
            excluded_from_history: is_secret,
            active_ephemeral_only: is_secret,
        };

        // Wipe any prior ephemeral secret whenever a new copy occurs.
        self.wipe_ephemeral_buffer();

        if is_secret {
            // Secrets replace the active slot ephemerally and NEVER enter history or logs.
            self.active_normal = None;
            self.active_ephemeral = Some(entry);
            self.record_audit(
                now_tick,
                "copy_ephemeral_secret",
                Some(entry_id),
                Some(origin_space_id),
                assessment.sensitivity,
                String::from("[REDACTED:SECRET]"),
            );
        } else {
            let preview_snippet = entry
                .primary()
                .map(|r| redact_for_audit(&r.payload, entry.sensitivity, 32))
                .unwrap_or_default();
            self.active_normal = Some(entry.clone());
            self.history.insert(0, entry);
            if self.history.len() > MAX_CLIPBOARD_HISTORY_ITEMS {
                for mut evicted in self.history.drain(MAX_CLIPBOARD_HISTORY_ITEMS..) {
                    evicted.wipe();
                }
            }
            self.record_audit(
                now_tick,
                "copy",
                Some(entry_id),
                Some(origin_space_id),
                assessment.sensitivity,
                preview_snippet,
            );
        }

        Ok(entry_id)
    }

    /// Returns the currently active clipboard entry (ephemeral secret or normal) if not expired.
    pub fn active_entry(&self, now_tick: u64) -> Option<&ClipboardEntry> {
        let entry = self
            .active_ephemeral
            .as_ref()
            .or(self.active_normal.as_ref())?;
        if entry.is_expired(now_tick) {
            None
        } else {
            Some(entry)
        }
    }

    /// Returns the active entry ID (if present and not expired).
    pub fn active_entry_id(&self, now_tick: u64) -> Option<u64> {
        self.active_entry(now_tick).map(|e| e.entry_id)
    }

    /// Returns the bounded non-secret clipboard history (newest first).
    ///
    /// Structurally guaranteed to NEVER include `Secret` or `ProtectedInput` items.
    pub fn history(&self) -> &[ClipboardEntry] {
        &self.history
    }

    /// Returns non-secret history entries belonging exclusively to `space_id`.
    pub fn history_for_space(&self, space_id: &SpaceId) -> Vec<&ClipboardEntry> {
        self.history
            .iter()
            .filter(|e| &e.origin_space_id == space_id && !e.excluded_from_history)
            .collect()
    }

    /// Returns the redacted audit/debug log (guaranteed free of secret content).
    pub fn audit_log(&self) -> &[ClipboardAuditEvent] {
        &self.audit_log
    }

    /// Performs a direct paste of the active item into `target_space_id`, enforcing expiry and
    /// per-space isolation (cross-space requires matching [`CrossSpaceApproval`]).
    pub fn paste_active(
        &self,
        target_space_id: &SpaceId,
        preferred_kind: ClipboardRepresentation,
        cross_space: Option<&CrossSpaceApproval>,
        now_tick: u64,
    ) -> Result<&TypedRepresentation, ClipboardError> {
        let entry = self
            .active_ephemeral
            .as_ref()
            .or(self.active_normal.as_ref())
            .ok_or(ClipboardError::EmptyClipboard)?;
        if entry.is_expired(now_tick) {
            return Err(ClipboardError::EntryExpired);
        }
        verify_space_boundary(entry, target_space_id, cross_space, now_tick)?;
        entry
            .representation(preferred_kind)
            .or_else(|| entry.primary())
            .ok_or(ClipboardError::EmptyClipboard)
    }

    /// Immediately wipes all ephemeral secret buffers, confidential active items, and pending
    /// peer transfer offers when the user session locks.
    pub fn on_session_lock(&mut self, now_tick: u64) {
        self.wipe_ephemeral_buffer();
        if self
            .active_normal
            .as_ref()
            .is_some_and(|e| e.sensitivity != Sensitivity::Normal)
            && let Some(mut entry) = self.active_normal.take()
        {
            entry.wipe();
        }
        // Defensively purge any secret/confidential entries if present in history.
        let mut retained = Vec::with_capacity(self.history.len());
        for mut item in self.history.drain(..) {
            if item.sensitivity == Sensitivity::Normal {
                retained.push(item);
            } else {
                item.wipe();
            }
        }
        self.history = retained;
        for mut offer in self.pending_offers.drain(..) {
            offer.wipe();
        }
        self.record_audit(
            now_tick,
            "session_lock_wipe",
            None,
            None,
            Sensitivity::Normal,
            String::from("wiped ephemeral secret buffers and pending peer offers"),
        );
    }

    /// Purges and zeroes all expired entries (ephemeral secret, active normal, history, offers).
    /// Returns the number of entries wiped.
    pub fn purge_expired(&mut self, now_tick: u64) -> usize {
        let mut wiped = 0usize;
        if self
            .active_ephemeral
            .as_ref()
            .is_some_and(|e| e.is_expired(now_tick))
        {
            self.wipe_ephemeral_buffer();
            wiped += 1;
        }
        if self
            .active_normal
            .as_ref()
            .is_some_and(|e| e.is_expired(now_tick))
            && let Some(mut entry) = self.active_normal.take()
        {
            entry.wipe();
            wiped += 1;
        }
        let mut retained = Vec::with_capacity(self.history.len());
        for mut item in self.history.drain(..) {
            if item.is_expired(now_tick) {
                item.wipe();
                wiped += 1;
            } else {
                retained.push(item);
            }
        }
        self.history = retained;

        let mut live_offers = Vec::with_capacity(self.pending_offers.len());
        for mut offer in self.pending_offers.drain(..) {
            if now_tick >= offer.expires_tick {
                offer.wipe();
                wiped += 1;
            } else {
                live_offers.push(offer);
            }
        }
        self.pending_offers = live_offers;
        wiped
    }

    /// Stages an explicit single-item cross-device peer transfer offer for the active entry.
    ///
    /// - Rejects `Secret` / `ProtectedInput` entries (`SecretExcludedFromPeerTransfer`).
    /// - Never syncs clipboard history (`single_item_only == true`, `history_synced == false`).
    /// - Verifies live [`PeerGrant`] and space boundary before staging.
    pub fn prepare_peer_transfer(
        &mut self,
        peer_id: &str,
        representation: ClipboardRepresentation,
        grant: &PeerGrant,
        now_tick: u64,
    ) -> Result<PeerTransferOffer, ClipboardError> {
        let entry = self
            .active_ephemeral
            .as_ref()
            .or(self.active_normal.as_ref())
            .ok_or(ClipboardError::EmptyClipboard)?;
        if entry.is_expired(now_tick) {
            return Err(ClipboardError::EntryExpired);
        }
        if entry.sensitivity.is_excluded_secret() || entry.excluded_from_history {
            return Err(ClipboardError::SecretExcludedFromPeerTransfer);
        }
        grant.validate_live(peer_id, &entry.origin_space_id, now_tick)?;

        let rep = entry
            .representation(representation)
            .or_else(|| entry.primary())
            .ok_or(ClipboardError::EmptyClipboard)?;
        if is_excluded_secret_text(&rep.payload) {
            return Err(ClipboardError::SecretExcludedFromPeerTransfer);
        }

        let offer_id = self.next_offer_id;
        self.next_offer_id = self.next_offer_id.saturating_add(1);
        let offer = PeerTransferOffer {
            offer_id,
            entry_id: entry.entry_id,
            origin_space_id: entry.origin_space_id.clone(),
            peer_id: String::from(peer_id),
            grant_id: grant.grant_id.clone(),
            representation: rep.kind,
            payload_bytes: rep.payload.len(),
            payload_preview: redact_for_audit(&rep.payload, entry.sensitivity, 64),
            single_item_only: true,
            history_synced: false,
            expires_tick: grant.expires_tick.min(entry.expires_tick),
        };
        self.pending_offers.push(offer.clone());
        Ok(offer)
    }

    /// Commits a staged single-item peer transfer after re-verifying the live [`PeerGrant`].
    ///
    /// Preserves the original clipboard entry byte-for-byte on both success and failure.
    pub fn commit_peer_transfer(
        &mut self,
        offer_id: u64,
        live_grant: &PeerGrant,
        now_tick: u64,
    ) -> Result<PeerTransferReceipt, ClipboardError> {
        let pos = self
            .pending_offers
            .iter()
            .position(|o| o.offer_id == offer_id)
            .ok_or(ClipboardError::OfferNotFound)?;
        let offer = self.pending_offers[pos].clone();

        // Live grant re-check before emitting any bytes to the remote peer.
        if live_grant.grant_id != offer.grant_id {
            return Err(ClipboardError::StaleRemoteGrant);
        }
        live_grant.validate_live(&offer.peer_id, &offer.origin_space_id, now_tick)?;
        if now_tick >= offer.expires_tick {
            let mut expired = self.pending_offers.remove(pos);
            expired.wipe();
            return Err(ClipboardError::StaleRemoteGrant);
        }

        let entry = self
            .active_normal
            .as_ref()
            .filter(|e| e.entry_id == offer.entry_id && !e.is_expired(now_tick))
            .ok_or(ClipboardError::EntryExpired)?;
        if entry.sensitivity.is_excluded_secret() {
            return Err(ClipboardError::SecretExcludedFromPeerTransfer);
        }
        let rep = entry
            .representation(offer.representation)
            .or_else(|| entry.primary())
            .ok_or(ClipboardError::EmptyClipboard)?;

        let receipt = PeerTransferReceipt {
            offer_id: offer.offer_id,
            entry_id: entry.entry_id,
            peer_id: offer.peer_id.clone(),
            representation: rep.kind,
            payload: rep.payload.clone(),
            history_items_sent: 0,
            content_as_data_only: true,
        };
        let mut done = self.pending_offers.remove(pos);
        done.wipe();
        self.record_audit(
            now_tick,
            "peer_transfer_single_item",
            Some(receipt.entry_id),
            Some(offer.origin_space_id),
            entry.sensitivity,
            format!("peer={} bytes={}", receipt.peer_id, receipt.payload.len()),
        );
        Ok(receipt)
    }

    /// Cancels a staged peer transfer offer, wiping its preview and preserving the original entry.
    pub fn cancel_peer_transfer(&mut self, offer_id: u64) -> bool {
        if let Some(pos) = self
            .pending_offers
            .iter()
            .position(|o| o.offer_id == offer_id)
        {
            let mut removed = self.pending_offers.remove(pos);
            removed.wipe();
            true
        } else {
            false
        }
    }

    /// Returns currently staged single-item peer transfer offers.
    pub fn pending_peer_offers(&self) -> &[PeerTransferOffer] {
        &self.pending_offers
    }

    fn wipe_ephemeral_buffer(&mut self) {
        if let Some(mut old) = self.active_ephemeral.take() {
            old.wipe();
        }
    }

    fn record_audit(
        &mut self,
        tick: u64,
        action: &str,
        entry_id: Option<u64>,
        space_id: Option<SpaceId>,
        sensitivity: Sensitivity,
        redacted_summary: String,
    ) {
        let seq = self.next_audit_seq;
        self.next_audit_seq = self.next_audit_seq.saturating_add(1);
        let safe_summary = if sensitivity.is_excluded_secret() {
            String::from("[REDACTED:SECRET]")
        } else {
            redacted_summary
        };
        self.audit_log.push(ClipboardAuditEvent {
            seq,
            tick,
            action: String::from(action),
            entry_id,
            space_id,
            sensitivity,
            redacted_summary: safe_summary,
        });
        if self.audit_log.len() > MAX_AUDIT_EVENTS {
            self.audit_log.remove(0);
        }
    }
}

pub(super) fn verify_space_boundary(
    entry: &ClipboardEntry,
    target_space_id: &SpaceId,
    cross_space: Option<&CrossSpaceApproval>,
    now_tick: u64,
) -> Result<(), ClipboardError> {
    if &entry.origin_space_id == target_space_id {
        return Ok(());
    }
    let Some(approval) = cross_space else {
        return Err(ClipboardError::SpaceBoundaryDenied);
    };
    if approval.revoked
        || now_tick >= approval.expires_tick
        || approval.entry_id != entry.entry_id
        || approval.from_space_id != entry.origin_space_id
        || &approval.to_space_id != target_space_id
    {
        return Err(ClipboardError::SpaceBoundaryDenied);
    }
    Ok(())
}

/// Checks whether a handler destination is remote.
pub(super) const fn is_remote_destination(dest: &TransformDestination) -> bool {
    matches!(dest, TransformDestination::Remote { .. })
}
