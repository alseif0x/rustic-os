// SPDX-License-Identifier: Apache-2.0
//! Keyboard-first & screen-reader-accessible [`DecisionInboxUi`] controller (`#295`, `#259`, `#318`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::compositor::Desktop;
use crate::input::{InputOrigin, KeyKind};
use crate::semantic::{Role, SemanticNode, SemanticTree};
use crate::surface::Rect;

use super::privacy::{LockScreenRedactedView, redact_for_lock_screen};
use super::{
    ATTENTION_UI_SCHEMA, AttentionUiError, FocusPanelUi, FocusProfileMode, MAX_ANNOUNCEMENT_LOG,
    MAX_DECISION_GROUPS, MAX_INBOX_CARDS, MAX_OPTIONS_PER_CARD, UiAnnouncement, UiAnnouncementKind,
    UiCardState, UiDecisionCard, UiDecisionGroup, UiGroupReviewStatus, UiInboxAction,
};

/// Keyboard-first, screen-reader-accessible Decision Inbox UI (`rustic-attention-ui-v1`).
#[derive(Clone, Debug)]
pub struct DecisionInboxUi {
    schema_version: &'static str,
    cards: Vec<UiDecisionCard>,
    groups: Vec<UiDecisionGroup>,
    selected_card_idx: usize,
    focused_option_idx: Option<usize>,
    locked: bool,
    focus_panel: FocusPanelUi,
    announcement_log: Vec<UiAnnouncement>,
    next_announcement_seq: u64,
}

impl Default for DecisionInboxUi {
    fn default() -> Self {
        Self::new()
    }
}

impl DecisionInboxUi {
    /// Creates an empty [`DecisionInboxUi`] in [`FocusProfileMode::Available`].
    pub const fn new() -> Self {
        Self {
            schema_version: ATTENTION_UI_SCHEMA,
            cards: Vec::new(),
            groups: Vec::new(),
            selected_card_idx: 0,
            focused_option_idx: None,
            locked: false,
            focus_panel: FocusPanelUi::new(),
            announcement_log: Vec::new(),
            next_announcement_seq: 1,
        }
    }

    pub const fn schema_version(&self) -> &'static str {
        self.schema_version
    }

    /// Structural `ADR-0007` invariant: never suppresses Trusted System Prompts.
    pub const fn suppresses_trusted_prompt(&self) -> bool {
        self.focus_panel.suppresses_trusted_prompt()
    }

    /// Structural `ADR-0002` invariant: bulk-approve across grouped items is permanently forbidden.
    pub const fn bulk_grant_merge_forbidden(&self) -> bool {
        true
    }

    pub const fn is_locked(&self) -> bool {
        self.locked
    }

    pub const fn focus_mode(&self) -> FocusProfileMode {
        self.focus_panel.mode()
    }

    pub const fn focus_panel(&self) -> &FocusPanelUi {
        &self.focus_panel
    }

    pub fn focus_panel_mut(&mut self) -> &mut FocusPanelUi {
        &mut self.focus_panel
    }

    pub fn cards(&self) -> &[UiDecisionCard] {
        &self.cards
    }

    pub fn groups(&self) -> &[UiDecisionGroup] {
        &self.groups
    }

    pub fn announcement_log(&self) -> &[UiAnnouncement] {
        &self.announcement_log
    }

    pub const fn selected_card_index(&self) -> usize {
        self.selected_card_idx
    }

    pub const fn focused_option_index(&self) -> Option<usize> {
        self.focused_option_idx
    }

    /// Returns the currently selected [`UiDecisionCard`], if the inbox is non-empty.
    pub fn current_card(&self) -> Option<&UiDecisionCard> {
        self.cards.get(self.selected_card_idx)
    }

    /// Counts open (pending or deferred) non-expired decision cards.
    pub fn pending_count(&self, now_tick: u64) -> usize {
        self.cards
            .iter()
            .filter(|c| c.state.is_open() && !c.is_expired(now_tick))
            .count()
    }

    /// Counts all open cards regardless of tick (used for generic lock-screen summary counts).
    pub fn open_count(&self) -> usize {
        self.cards.iter().filter(|c| c.state.is_open()).count()
    }

    /// Inserts a validated N-way [`UiDecisionCard`] (`1..=9` options).
    pub fn push_card(&mut self, card: UiDecisionCard) -> Result<(), AttentionUiError> {
        if self.cards.len() >= MAX_INBOX_CARDS {
            return Err(AttentionUiError::CapacityExceeded);
        }
        if card.options.is_empty() || card.options.len() > MAX_OPTIONS_PER_CARD {
            return Err(AttentionUiError::InvalidOptionCount);
        }
        if self.cards.iter().any(|c| c.request_id == card.request_id) {
            return Err(AttentionUiError::DuplicateCardId);
        }
        let was_empty = self.cards.is_empty();
        self.cards.push(card);
        if was_empty {
            self.selected_card_idx = 0;
            self.focused_option_idx = Some(0);
        }
        Ok(())
    }

    /// Registers a [`UiDecisionGroup`] with `bulk_grant_merge_forbidden = true` enforced.
    pub fn register_group(&mut self, mut group: UiDecisionGroup) -> Result<(), AttentionUiError> {
        if self.groups.len() >= MAX_DECISION_GROUPS {
            return Err(AttentionUiError::CapacityExceeded);
        }
        if self.groups.iter().any(|g| g.group_id == group.group_id) {
            return Err(AttentionUiError::DuplicateGroupId);
        }
        group.bulk_grant_merge_forbidden = true;
        self.groups.push(group);
        Ok(())
    }

    /// Computes per-item individual review status for a registered group.
    pub fn group_review_status(
        &self,
        group_id: &str,
    ) -> Result<UiGroupReviewStatus, AttentionUiError> {
        let group = self
            .groups
            .iter()
            .find(|g| g.group_id == group_id)
            .ok_or(AttentionUiError::GroupNotFound)?;
        let mut resolved = 0usize;
        let mut pending = 0usize;
        let mut stale = 0usize;
        for req_id in &group.request_ids {
            if let Some(card) = self.cards.iter().find(|c| c.request_id == *req_id) {
                match card.state {
                    UiCardState::Resolved { .. } => resolved += 1,
                    UiCardState::Pending | UiCardState::Deferred { .. } => {
                        pending += 1;
                        if card.is_stale() {
                            stale += 1;
                        }
                    }
                    UiCardState::Cancelled | UiCardState::Expired => {}
                }
            }
        }
        Ok(UiGroupReviewStatus {
            group_id: group.group_id.clone(),
            title: group.title.clone(),
            total_items: group.request_ids.len(),
            resolved_items: resolved,
            pending_items: pending,
            stale_items: stale,
            individual_review_required: true,
            bulk_grant_merge_forbidden: true,
        })
    }

    /// Structurally forbids bulk-approving all items in a [`UiDecisionGroup`] (`ADR-0002`).
    ///
    /// Always fails closed with [`AttentionUiError::BulkGrantMergeForbidden`] and records a
    /// screen-reader refusal notice.
    pub fn attempt_bulk_approve_group(
        &mut self,
        group_id: &str,
        _origin: InputOrigin,
    ) -> Result<(), AttentionUiError> {
        if !self.groups.iter().any(|g| g.group_id == group_id) {
            return Err(AttentionUiError::GroupNotFound);
        }
        self.push_announcement(
            UiAnnouncementKind::PolicyRefusal,
            false,
            format!(
                "Bulk approve blocked for group '{group_id}': ADR-0002 requires individual review of every decision."
            ),
        );
        Err(AttentionUiError::BulkGrantMergeForbidden)
    }

    /// Updates the live content digest for `request_id`; when it drifts from
    /// `expected_content_digest`, marks the card stale, disables apply, and announces the warning.
    pub fn update_live_content_digest(
        &mut self,
        request_id: &str,
        new_digest: impl Into<String>,
        reason: Option<String>,
    ) -> Result<bool, AttentionUiError> {
        let card = self
            .cards
            .iter_mut()
            .find(|c| c.request_id == request_id)
            .ok_or(AttentionUiError::CardNotFound)?;
        card.live_content_digest = new_digest.into();
        if card.live_content_digest != card.expected_content_digest {
            card.stale_reason =
                Some(reason.unwrap_or_else(|| {
                    String::from("draft or package set changed after proposal")
                }));
            let title = card.title.clone();
            let banner = card.stale_evidence_banner().unwrap_or_default();
            self.push_announcement(
                UiAnnouncementKind::StaleDraftInvalidated,
                true,
                format!("Stale draft on '{title}': {banner}"),
            );
            Ok(true)
        } else {
            card.stale_reason = None;
            Ok(false)
        }
    }

    /// Marks any open card whose `deadline_tick <= now_tick` as [`UiCardState::Expired`].
    /// Timeout NEVER grants access.
    pub fn expire_due_cards(&mut self, now_tick: u64) -> usize {
        let mut count = 0usize;
        for card in &mut self.cards {
            if card.state.is_open() && now_tick >= card.deadline_tick {
                card.state = UiCardState::Expired;
                count += 1;
            }
        }
        count
    }

    /// Locks the inbox & focus panel, hiding all private previews behind lock-screen redaction.
    pub fn lock(&mut self) {
        self.locked = true;
        self.focus_panel.on_lock();
        let redacted = self.redact_for_lock_screen();
        self.push_announcement(
            UiAnnouncementKind::LockPrivacy,
            false,
            redacted.a11y_announcement,
        );
    }

    /// Locks the inbox & focus panel and clears private notification previews from [`Desktop`].
    pub fn lock_with_desktop(&mut self, desktop: &mut Desktop) {
        desktop.clear_private_previews_on_lock();
        self.lock();
    }

    /// Unlocks the inbox & focus panel for interactive human review.
    pub fn unlock(&mut self) {
        self.locked = false;
        self.focus_panel.on_unlock();
    }

    /// Produces the lock-screen privacy-redacted summary view (zero private text or drafts).
    pub fn redact_for_lock_screen(&self) -> LockScreenRedactedView {
        redact_for_lock_screen(self, &self.focus_panel)
    }

    /// Handles full keyboard-only navigation and actions:
    /// - `Up` / `Down`: select decision request
    /// - `1..=9`: focus typed option on current card
    /// - `Enter`: apply/approve focused option (hardware-origin gated for human-only actions;
    ///   disabled when stale, expired, or locked)
    /// - `D` / `d`: defer current request
    /// - `Esc`: dismiss/cancel current selection or review
    /// - `F` / `f`: cycle focus mode (`Available`/`Focus`/`Meeting`/`Rest`/`Overnight`)
    pub fn handle_key(
        &mut self,
        key: KeyKind,
        origin: InputOrigin,
        now_tick: u64,
    ) -> Result<UiInboxAction, AttentionUiError> {
        match key {
            KeyKind::Char('f' | 'F') => {
                let (previous, current) = self.focus_panel.cycle_mode();
                self.push_announcement(
                    UiAnnouncementKind::FocusModeChanged,
                    false,
                    format!(
                        "Focus mode changed from {} to {}. {}",
                        previous.label(),
                        current.label(),
                        current.a11y_policy_note()
                    ),
                );
                return Ok(UiInboxAction::FocusModeChanged { previous, current });
            }
            KeyKind::Escape => {
                let request_id = self.current_card().map(|c| c.request_id.clone());
                self.focused_option_idx = None;
                self.push_announcement(
                    UiAnnouncementKind::DecisionDismissed,
                    false,
                    String::from("Decision review dismissed. No authority granted."),
                );
                return Ok(UiInboxAction::Dismissed { request_id });
            }
            _ => {}
        }

        if self.locked {
            self.push_announcement(
                UiAnnouncementKind::LockPrivacy,
                false,
                String::from("Screen locked. Unlock to review pending decisions."),
            );
            return Err(AttentionUiError::LockedScreenInteractionDenied);
        }

        if self.cards.is_empty() {
            return Err(AttentionUiError::EmptyInbox);
        }

        match key {
            KeyKind::Up => {
                let len = self.cards.len();
                self.selected_card_idx = (self.selected_card_idx + len - 1) % len;
                self.focused_option_idx = Some(0);
                let req_id = self.cards[self.selected_card_idx].request_id.clone();
                let ann = self.a11y_announce_current(now_tick);
                self.push_announcement(UiAnnouncementKind::SelectionChanged, false, ann);
                Ok(UiInboxAction::SelectedRequest {
                    request_id: req_id,
                    index: self.selected_card_idx,
                })
            }
            KeyKind::Down => {
                let len = self.cards.len();
                self.selected_card_idx = (self.selected_card_idx + 1) % len;
                self.focused_option_idx = Some(0);
                let req_id = self.cards[self.selected_card_idx].request_id.clone();
                let ann = self.a11y_announce_current(now_tick);
                self.push_announcement(UiAnnouncementKind::SelectionChanged, false, ann);
                Ok(UiInboxAction::SelectedRequest {
                    request_id: req_id,
                    index: self.selected_card_idx,
                })
            }
            KeyKind::Char(ch @ '1'..='9') => {
                let opt_idx = (ch as u8 - b'1') as usize;
                let card = &self.cards[self.selected_card_idx];
                if opt_idx >= card.options.len() {
                    return Err(AttentionUiError::OptionOutOfRange);
                }
                self.focused_option_idx = Some(opt_idx);
                let req_id = card.request_id.clone();
                let choice_id = card.options[opt_idx].choice_id.clone();
                let ann = self.a11y_announce_current(now_tick);
                self.push_announcement(UiAnnouncementKind::OptionFocused, false, ann);
                Ok(UiInboxAction::FocusedOption {
                    request_id: req_id,
                    option_index: opt_idx,
                    choice_id,
                })
            }
            KeyKind::Char('d' | 'D') => {
                let card = &mut self.cards[self.selected_card_idx];
                if !card.state.is_open() {
                    return Err(AttentionUiError::AlreadyResolved);
                }
                if card.is_expired(now_tick) {
                    card.state = UiCardState::Expired;
                    return Err(AttentionUiError::CardExpired);
                }
                card.state = UiCardState::Deferred {
                    deferred_at_tick: now_tick,
                };
                let req_id = card.request_id.clone();
                let title = card.title.clone();
                self.push_announcement(
                    UiAnnouncementKind::DecisionDeferred,
                    false,
                    format!("Deferred decision '{title}'. No authority granted."),
                );
                Ok(UiInboxAction::Deferred { request_id: req_id })
            }
            KeyKind::Enter => self.commit_focused_option(origin, now_tick),
            _ => Ok(UiInboxAction::NoOp),
        }
    }

    fn commit_focused_option(
        &mut self,
        origin: InputOrigin,
        now_tick: u64,
    ) -> Result<UiInboxAction, AttentionUiError> {
        let opt_idx = self
            .focused_option_idx
            .ok_or(AttentionUiError::NoOptionFocused)?;
        let card = &mut self.cards[self.selected_card_idx];
        if !card.state.is_open() {
            return Err(if matches!(card.state, UiCardState::Expired) {
                AttentionUiError::CardExpired
            } else {
                AttentionUiError::AlreadyResolved
            });
        }
        if card.is_expired(now_tick) {
            card.state = UiCardState::Expired;
            return Err(AttentionUiError::CardExpired);
        }
        if card.is_stale() {
            let title = card.title.clone();
            self.push_announcement(
                UiAnnouncementKind::StaleDraftInvalidated,
                true,
                format!(
                    "Apply blocked for '{title}': draft evidence is stale and must be re-reviewed."
                ),
            );
            return Err(AttentionUiError::StaleEvidenceDraftChanged);
        }
        if opt_idx >= card.options.len() {
            return Err(AttentionUiError::OptionOutOfRange);
        }
        let requires_hw = card.option_requires_hardware_origin(opt_idx);
        if requires_hw && !origin.is_hardware() {
            self.push_announcement(
                UiAnnouncementKind::PolicyRefusal,
                true,
                String::from(
                    "Approval blocked: human-only decision requires physical hardware input (ADR-0007).",
                ),
            );
            return Err(AttentionUiError::HardwareOriginRequired);
        }

        let choice_id = card.options[opt_idx].choice_id.clone();
        let choice_label = card.options[opt_idx].label.clone();
        let request_id = card.request_id.clone();
        let title = card.title.clone();
        card.state = UiCardState::Resolved {
            choice_id: choice_id.clone(),
            option_index: opt_idx,
            resolved_at_tick: now_tick,
        };
        self.push_announcement(
            UiAnnouncementKind::DecisionResolved,
            false,
            format!(
                "Committed individual decision '{title}': Option {} ({choice_label}).",
                opt_idx + 1
            ),
        );
        Ok(UiInboxAction::OptionCommitted {
            request_id,
            choice_id,
            option_index: opt_idx,
            required_hardware_origin: requires_hw,
            individual_review: true,
        })
    }

    /// Generates a concise, unambiguous screen-reader announcement for the currently selected
    /// decision card (or lock-screen redacted view when locked).
    pub fn a11y_announce_current(&self, now_tick: u64) -> String {
        if self.locked {
            return self.redact_for_lock_screen().a11y_announcement;
        }
        let Some(card) = self.current_card() else {
            return format!(
                "Decision Inbox empty. Focus: {}.",
                self.focus_panel.mode().label()
            );
        };
        let pos = self.selected_card_idx + 1;
        let total = self.cards.len();
        let expiry = if card.is_expired(now_tick) {
            String::from("EXPIRED (no access granted)")
        } else {
            format!("expires in {} ticks", card.remaining_ticks(now_tick))
        };
        let mut parts = Vec::new();
        parts.push(format!(
            "Decision {pos} of {total}: {} ({}, {}). Requester: {}. {} blocked tasks, {expiry}.",
            card.title,
            card.risk_level.label(),
            card.route.label(),
            card.requester,
            card.blocked_work_count,
        ));
        if let Some(group_id) = &card.group_id {
            let gtitle = self
                .groups
                .iter()
                .find(|g| g.group_id == *group_id)
                .map_or(group_id.as_str(), |g| g.title.as_str());
            parts.push(format!(
                "Group '{gtitle}': individual review required (bulk approve disabled)."
            ));
        }
        if let Some(stale) = card.stale_evidence_banner() {
            parts.push(stale);
        }
        if let Some(badge) = card.recommendation_badge() {
            parts.push(badge);
        }
        if let Some(opt_idx) = self.focused_option_idx
            && let Some(opt) = card.options.get(opt_idx)
        {
            let hw = if card.option_requires_hardware_origin(opt_idx) {
                " [Hardware confirm required]"
            } else {
                ""
            };
            parts.push(format!(
                "Focused option {} of {}: {} - {}{hw}. Action: {}.",
                opt_idx + 1,
                card.options.len(),
                opt.label,
                opt.consequences,
                card.approval_button_label(opt_idx, now_tick),
            ));
        } else {
            parts.push(format!(
                "{} options available; press keys 1-{} to focus an option.",
                card.options.len(),
                card.options.len()
            ));
        }
        parts.join(" ")
    }

    /// Returns the active urgent bypass banner for screen-reader and visual chrome consumption.
    pub fn a11y_urgent_banner(&self) -> Option<String> {
        if let Some(banner) = self.focus_panel.a11y_urgent_banner() {
            return Some(String::from(banner));
        }
        if !self.locked
            && let Some(card) = self.current_card()
            && let Some(stale) = card.stale_evidence_banner()
        {
            return Some(stale);
        }
        None
    }

    /// Projects the active inbox (or lock-screen redacted view) into a compositor [`SemanticTree`].
    ///
    /// Guarantees:
    /// - Zero `"Approve All"` button is ever emitted.
    /// - Recommendation badge is a passive `Role::Label` separate from the apply `Role::Button`.
    /// - Stale or expired apply controls degrade to non-pressable `Role::Label` with `value = "disabled"`.
    /// - While locked, zero private titles, draft snippets, or requesters appear in the tree.
    pub fn to_semantic_tree(&self, bounds: Rect, now_tick: u64) -> SemanticTree {
        if self.locked {
            let redacted = self.redact_for_lock_screen();
            let mut tree = SemanticTree::for_window("Decision Inbox (Locked)", bounds);
            let mut summary = SemanticNode::new(
                1,
                Role::Label,
                "lock_summary",
                Rect::new(8, 8, bounds.w.saturating_sub(16), 28),
            );
            summary.text = redacted.summary_line;
            tree.add_node(0, summary);
            for (idx, notice) in redacted.safety_notices.iter().enumerate() {
                let mut alert = SemanticNode::new(
                    (idx as u32) + 2,
                    Role::StatusBar,
                    "lock_safety_notice",
                    Rect::new(8, 44 + (idx as i32) * 32, bounds.w.saturating_sub(16), 26),
                );
                alert.text = notice.text.clone();
                tree.add_node(0, alert);
            }
            return tree;
        }

        let mut tree = SemanticTree::for_window("Decision Inbox", bounds);
        let mut next_id = 1u32;
        let mut y = 8i32;
        let w = bounds.w.saturating_sub(16);

        if let Some(banner) = self.a11y_urgent_banner() {
            let mut node = SemanticNode::new(
                next_id,
                Role::StatusBar,
                "urgent_banner",
                Rect::new(8, y, w, 26),
            );
            node.text = banner;
            tree.add_node(0, node);
            next_id += 1;
            y += 32;
        }

        let Some(card) = self.current_card() else {
            let mut empty =
                SemanticNode::new(next_id, Role::Label, "inbox_empty", Rect::new(8, y, w, 26));
            empty.text = format!(
                "No pending decisions (Focus: {})",
                self.focus_panel.mode().label()
            );
            tree.add_node(0, empty);
            return tree;
        };

        let mut header = SemanticNode::new(
            next_id,
            Role::Heading,
            "decision_title",
            Rect::new(8, y, w, 26),
        );
        header.text = format!(
            "{} [{} | {}]",
            card.title,
            card.risk_level.label(),
            card.requester
        );
        tree.add_node(0, header);
        next_id += 1;
        y += 30;

        if let Some(badge) = card.recommendation_badge() {
            let mut rec = SemanticNode::new(
                next_id,
                Role::Label,
                "recommendation_badge",
                Rect::new(8, y, w, 24),
            );
            rec.text = badge;
            tree.add_node(0, rec);
            next_id += 1;
            y += 28;
        }

        for (idx, opt) in card.options.iter().enumerate() {
            let mut item = SemanticNode::new(
                next_id,
                Role::ListItem,
                format!("option_{}", idx + 1),
                Rect::new(8, y, w, 26),
            );
            item.text = format!("{}. {} - {}", idx + 1, opt.label, opt.consequences);
            item.focused = self.focused_option_idx == Some(idx);
            item.actions.push(String::from("focus"));
            tree.add_node(0, item);
            next_id += 1;
            y += 30;
        }

        let opt_idx = self.focused_option_idx.unwrap_or(0);
        let apply_enabled = card.can_apply_option(opt_idx, now_tick);
        let apply_role = if apply_enabled {
            Role::Button
        } else {
            Role::Label
        };
        let mut apply_btn = SemanticNode::new(
            next_id,
            apply_role,
            "apply_decision",
            Rect::new(8, y, w, 30),
        );
        apply_btn.text = card.approval_button_label(opt_idx, now_tick);
        apply_btn.value = if !apply_enabled {
            String::from("disabled")
        } else if card.option_requires_hardware_origin(opt_idx) {
            String::from("hardware_confirm_required")
        } else {
            String::from("enabled")
        };
        if apply_enabled {
            apply_btn.actions.push(String::from("click"));
        }
        tree.add_node(0, apply_btn);
        next_id += 1;
        y += 34;

        let defer_enabled = card.state.is_open() && !card.is_expired(now_tick);
        let defer_role = if defer_enabled {
            Role::Button
        } else {
            Role::Label
        };
        let mut defer_btn = SemanticNode::new(
            next_id,
            defer_role,
            "defer_decision",
            Rect::new(8, y, w, 28),
        );
        defer_btn.text = String::from("Defer (D)");
        defer_btn.value = if defer_enabled {
            String::from("enabled")
        } else {
            String::from("disabled")
        };
        if defer_enabled {
            defer_btn.actions.push(String::from("click"));
        }
        tree.add_node(0, defer_btn);

        tree
    }

    fn push_announcement(&mut self, kind: UiAnnouncementKind, urgent: bool, text: String) {
        let seq = self.next_announcement_seq;
        self.next_announcement_seq = seq.saturating_add(1);
        if self.announcement_log.len() >= MAX_ANNOUNCEMENT_LOG {
            self.announcement_log.remove(0);
        }
        self.announcement_log.push(UiAnnouncement {
            seq,
            kind,
            urgent,
            text,
        });
    }
}
