// SPDX-License-Identifier: Apache-2.0
//! Phase F3b Compositor-Owned Trusted System Prompt (`ADR-0006` / `PR 9`).
//!
//! Renders an unforgeable, full-screen modal Aurora Forge v5 security dialog directly inside
//! the compositor above all client windows, shell bars, and M92 overlays, enforcing:
//! - Never inserted into `Desktop::windows` (invisible to `ui.windows`, `ui.tree`, `ui.action`,
//!   `ui.move`, `ui.resize`, `ui.close`, and `ui.capture`).
//! - 800 ms anti-clickjacking arming delay before `Allow` / `Enter` can be accepted (`Deny` / `Esc`
//!   remain immediately available at `t = 0 ms`).
//! - Strict `InputOrigin::Hardware` provenance enforcement (all synthetic input is dropped).
//! - Modal interception ahead of all global shortcuts (`Super`, `Alt+Tab`, Control Center,
//!   Quick Drawer, Mission Control, Snap Picker, Clipboard History).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::color::{Color, blend_argb_over_opaque};
use crate::draw::{fill_rounded_rect_clipped, fill_rounded_rect_corners, stroke_rounded_rect};
use crate::glyph_atlas::{FontFamily, FontWeight};
use crate::icons::{CursorShape, IconId};
use crate::input::{
    ABS_MAX, InputEvent, InputOrigin, KEY_ENTER, KEY_ESC, KEY_KPENTER, KEY_LEFTALT, KEY_LEFTCTRL,
    KEY_LEFTMETA, KEY_LEFTSHIFT, KEY_RIGHTALT, KEY_RIGHTCTRL, KEY_RIGHTMETA, KEY_RIGHTSHIFT,
    MouseButton,
};
use crate::shadow::ShadowElevation;
use crate::surface::Rect;

use super::render::{draw_frosted_card, draw_text_w, draw_vcentered};
use super::shell_bar_draw::draw_centered_icon;
use super::shell_theme::{ShellPalette, dp};
use super::{Desktop, DesktopOutcome, ThemeMode};

/// Mandatory anti-clickjacking arming hold before Allow / Enter is accepted (800 ms).
pub const TRUSTED_PROMPT_ARMING_DELAY_MS: u64 = 800;
/// Maximum detail lines displayed inside the trusted system prompt card.
pub const TRUSTED_PROMPT_MAX_DETAIL_LINES: usize = 8;
const MAX_VISIBLE_DETAIL_LINES: usize = 6;

/// Category of compositor-owned trusted system prompt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TrustedPromptKind {
    #[default]
    Approval = 0,
    Pairing = 1,
    Permission = 2,
}

impl TrustedPromptKind {
    /// Decodes a `u8` wire discriminant (`0 = Approval`, `1 = Pairing`, `2 = Permission`).
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Approval),
            1 => Some(Self::Pairing),
            2 => Some(Self::Permission),
            _ => None,
        }
    }

    /// Parses `"approval"`, `"pairing"`, or `"permission"` (ASCII case-insensitive).
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.eq_ignore_ascii_case("approval") {
            Some(Self::Approval)
        } else if raw.eq_ignore_ascii_case("pairing") {
            Some(Self::Pairing)
        } else if raw.eq_ignore_ascii_case("permission") {
            Some(Self::Permission)
        } else {
            None
        }
    }

    /// Canonical lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approval => "approval",
            Self::Pairing => "pairing",
            Self::Permission => "permission",
        }
    }

    const fn badge_label(self) -> &'static str {
        match self {
            Self::Approval => "APPROVAL",
            Self::Pairing => "PAIRING",
            Self::Permission => "PERMISSION",
        }
    }

    const fn icon(self) -> IconId {
        match self {
            Self::Approval => IconId::ShieldCheck,
            Self::Pairing => IconId::Lock,
            Self::Permission => IconId::Shield,
        }
    }
}

/// Complete specification for one compositor-owned trusted system prompt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedPromptRequest {
    pub prompt_id: u64,
    pub kind: TrustedPromptKind,
    pub title: String,
    pub actor: String,
    pub action_summary: String,
    pub detail_lines: Vec<String>,
    /// Untrusted agent-supplied rationale, always rendered distinctly with `"Agent states: "` prefix.
    pub agent_reason: Option<String>,
    pub digest_short: String,
    pub allow_label: String,
    pub deny_label: String,
    pub created_ms: u64,
}

/// Final human or administrative outcome of a trusted system prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TrustedPromptDecision {
    Approved = 1,
    Denied = 2,
    Dismissed = 3,
}

impl TrustedPromptDecision {
    /// Decodes a `u8` wire discriminant (`1 = Approved`, `2 = Denied`, `3 = Dismissed`).
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Approved),
            2 => Some(Self::Denied),
            3 => Some(Self::Dismissed),
            _ => None,
        }
    }

    /// Canonical lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Dismissed => "dismissed",
        }
    }
}

/// Interactive button inside the trusted system prompt footer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TrustedPromptButton {
    Allow,
    Deny,
}

/// Compositor-owned trusted system prompt state machine.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustedPromptState {
    active: Option<TrustedPromptRequest>,
    created_ms: u64,
    now_ms: u64,
    was_armed: bool,
    hovered_button: Option<TrustedPromptButton>,
    last_decision: Option<(u64, TrustedPromptDecision)>,
    next_auto_id: u64,
}

impl TrustedPromptState {
    /// Anti-clickjacking arming hold duration in milliseconds (`800 ms`).
    pub const ARMING_DELAY_MS: u64 = TRUSTED_PROMPT_ARMING_DELAY_MS;

    /// Creates an empty idle trusted prompt state.
    pub const fn new() -> Self {
        Self {
            active: None,
            created_ms: 0,
            now_ms: 0,
            was_armed: false,
            hovered_button: None,
            last_decision: None,
            next_auto_id: 1,
        }
    }

    /// Returns `true` while a trusted prompt modal is currently active on screen.
    pub const fn is_active(&self) -> bool {
        self.active.is_some()
    }

    /// Borrows the currently active trusted prompt request, if any.
    pub fn active(&self) -> Option<&TrustedPromptRequest> {
        self.active.as_ref()
    }

    /// Returns the creation timestamp (`ms`) of the active prompt.
    pub const fn created_ms(&self) -> u64 {
        self.created_ms
    }

    /// Returns the compositor's current monotonic clock (`ms`) tracked for arming.
    pub const fn now_ms(&self) -> u64 {
        self.now_ms
    }

    /// Returns `true` iff a prompt is active AND at least [`Self::ARMING_DELAY_MS`] (`800 ms`)
    /// have elapsed since `created_ms`.
    pub const fn is_armed(&self, now_ms: u64) -> bool {
        self.active.is_some() && now_ms.saturating_sub(self.created_ms) >= Self::ARMING_DELAY_MS
    }

    /// Returns milliseconds remaining until the active prompt becomes armed (`0` once armed or idle).
    pub const fn remaining_arming_ms(&self, now_ms: u64) -> u64 {
        if self.active.is_none() {
            return 0;
        }
        let elapsed = now_ms.saturating_sub(self.created_ms);
        Self::ARMING_DELAY_MS.saturating_sub(elapsed)
    }

    /// Returns the currently hovered trusted prompt button, if any.
    pub const fn hovered_button(&self) -> Option<TrustedPromptButton> {
        self.hovered_button
    }

    /// Peeks the most recent `(prompt_id, decision)` without consuming it.
    pub const fn last_decision(&self) -> Option<(u64, TrustedPromptDecision)> {
        self.last_decision
    }

    /// Consumes and returns the pending `(prompt_id, decision)` ready for broker/caller polling.
    pub fn take_decision(&mut self) -> Option<(u64, TrustedPromptDecision)> {
        self.last_decision.take()
    }
}

struct TrustedPromptLayout {
    card: Rect,
    header_stripe: Rect,
    icon_box: Rect,
    eyebrow_rect: Rect,
    title_rect: Rect,
    meta_row: Rect,
    facts_box: Rect,
    summary_rect: Rect,
    detail_y0: i32,
    detail_row_h: u32,
    visible_details: usize,
    reason_box: Option<Rect>,
    footer_hint: Rect,
    deny_btn: Rect,
    allow_btn: Rect,
}

impl TrustedPromptLayout {
    fn compute(desktop: &Desktop, req: &TrustedPromptRequest) -> Self {
        let s = u32::from(desktop.scale_pct);
        let dw = desktop.width();
        let dh = desktop.height();
        let pad = dp(20, s);
        let gap = dp(10, s);
        let max_w = dw.saturating_sub(dp(32, s)).max(280);
        let card_w = dp(540, s).min(max_w);

        let visible_details = req.detail_lines.len().min(MAX_VISIBLE_DETAIL_LINES);
        let has_reason = req.agent_reason.as_ref().is_some_and(|r| !r.is_empty());

        let stripe_h = dp(4, s);
        let header_h = dp(44, s);
        let meta_h = dp(24, s);
        let summary_h = dp(22, s);
        let detail_row_h = dp(19, s);
        let facts_pad = dp(12, s);
        let facts_h = facts_pad * 2
            + summary_h
            + if visible_details > 0 {
                dp(6, s) + (visible_details as u32) * detail_row_h
            } else {
                0
            };
        let reason_h = if has_reason { dp(52, s) } else { 0 };
        let footer_h = dp(38, s);

        let raw_h = stripe_h
            + pad
            + header_h
            + gap
            + meta_h
            + gap
            + facts_h
            + if has_reason { gap + reason_h } else { 0 }
            + dp(14, s)
            + footer_h
            + pad;
        let max_h = dh.saturating_sub(dp(28, s)).max(220);
        let card_h = raw_h.min(max_h);

        let card_x = (dw.saturating_sub(card_w) / 2) as i32;
        let card_y = (dh.saturating_sub(card_h) / 2) as i32;
        let card = Rect::new(card_x, card_y, card_w, card_h);
        let header_stripe = Rect::new(card.x, card.y, card.w, stripe_h);

        let ix = card.x + pad as i32;
        let iw = card.w.saturating_sub(pad * 2);
        let mut cy = card.y + (stripe_h + pad) as i32;

        let icon_sz = dp(40, s);
        let icon_box = Rect::new(ix, cy, icon_sz, icon_sz);
        let tx = ix + (icon_sz + dp(12, s)) as i32;
        let tw = iw.saturating_sub(icon_sz + dp(12, s));
        let eyebrow_rect = Rect::new(tx, cy, tw, dp(16, s));
        let title_rect = Rect::new(tx, cy + dp(18, s) as i32, tw, dp(24, s));
        cy += (header_h + gap) as i32;

        let meta_row = Rect::new(ix, cy, iw, meta_h);
        cy += (meta_h + gap) as i32;

        let footer_y = card.bottom() - (pad + footer_h) as i32;
        let avail_for_body = (footer_y - dp(12, s) as i32 - cy).max(dp(48, s) as i32) as u32;
        let actual_reason_h = if has_reason {
            reason_h.min(avail_for_body / 3)
        } else {
            0
        };
        let actual_facts_h = if has_reason {
            facts_h.min(avail_for_body.saturating_sub(actual_reason_h + gap))
        } else {
            facts_h.min(avail_for_body)
        };
        let facts_box = Rect::new(ix, cy, iw, actual_facts_h);
        let summary_rect = Rect::new(
            facts_box.x + facts_pad as i32,
            facts_box.y + facts_pad as i32,
            facts_box.w.saturating_sub(facts_pad * 2),
            summary_h,
        );
        let detail_y0 = summary_rect.bottom() + dp(6, s) as i32;
        cy += actual_facts_h as i32;

        let reason_box = if has_reason && actual_reason_h >= dp(28, s) {
            cy += gap as i32;
            Some(Rect::new(ix, cy, iw, actual_reason_h))
        } else {
            None
        };

        let btn_w = dp(124, s).min(iw / 3);
        let btn_gap = dp(10, s);
        let allow_x = card.right() - (pad + btn_w) as i32;
        let deny_x = allow_x - (btn_w + btn_gap) as i32;
        let allow_btn = Rect::new(allow_x, footer_y, btn_w, footer_h);
        let deny_btn = Rect::new(deny_x, footer_y, btn_w, footer_h);
        let hint_w = (deny_x - ix).saturating_sub(dp(8, s) as i32).max(0) as u32;
        let footer_hint = Rect::new(ix, footer_y, hint_w, footer_h);

        Self {
            card,
            header_stripe,
            icon_box,
            eyebrow_rect,
            title_rect,
            meta_row,
            facts_box,
            summary_rect,
            detail_y0,
            detail_row_h,
            visible_details,
            reason_box,
            footer_hint,
            deny_btn,
            allow_btn,
        }
    }
}

impl Desktop {
    /// Returns `true` when a compositor-owned trusted system prompt is active.
    pub const fn has_trusted_prompt(&self) -> bool {
        self.trusted_prompt.is_active()
    }

    /// Borrows the live [`TrustedPromptState`] owned by this compositor.
    pub const fn trusted_prompt_state(&self) -> &TrustedPromptState {
        &self.trusted_prompt
    }

    /// Displays a compositor-owned trusted system prompt above all client windows and overlays.
    ///
    /// Never inserts a window into `Desktop::windows`. Returns the assigned `prompt_id`.
    pub fn show_trusted_prompt(&mut self, mut req: TrustedPromptRequest) -> u64 {
        if req.prompt_id == 0 {
            let id = self.trusted_prompt.next_auto_id.max(1);
            self.trusted_prompt.next_auto_id = id.saturating_add(1).max(1);
            req.prompt_id = id;
        } else if req.prompt_id >= self.trusted_prompt.next_auto_id {
            self.trusted_prompt.next_auto_id = req.prompt_id.saturating_add(1).max(1);
        }
        if req.allow_label.is_empty() {
            req.allow_label = String::from("Allow");
        }
        if req.deny_label.is_empty() {
            req.deny_label = String::from("Deny");
        }
        if req.detail_lines.len() > TRUSTED_PROMPT_MAX_DETAIL_LINES {
            req.detail_lines.truncate(TRUSTED_PROMPT_MAX_DETAIL_LINES);
        }
        if req.created_ms == 0 {
            req.created_ms = self.trusted_prompt.now_ms;
        } else {
            self.trusted_prompt.now_ms = self.trusted_prompt.now_ms.max(req.created_ms);
        }
        let prompt_id = req.prompt_id;
        let created_ms = req.created_ms;

        // Abort any in-flight drag or popup so background windows cannot interfere with the modal.
        self.drag = None;
        self.snap_preview = None;
        self.context_menu = None;
        self.tray_popup = None;
        self.alt_tab = None;
        self.super_tap_clean = false;

        self.trusted_prompt.active = Some(req);
        self.trusted_prompt.created_ms = created_ms;
        self.trusted_prompt.was_armed = self.trusted_prompt.is_armed(self.trusted_prompt.now_ms);
        self.trusted_prompt.hovered_button = None;
        self.trusted_prompt.last_decision = None;
        self.set_cursor_shape(CursorShape::Arrow);
        self.mark_full_dirty();
        prompt_id
    }

    /// Administratively dismisses the active trusted prompt (recording `Dismissed`), returning
    /// `true` if an active prompt was closed.
    pub fn dismiss_trusted_prompt(&mut self, prompt_id: Option<u64>) -> bool {
        let Some(active_id) = self.trusted_prompt.active.as_ref().map(|r| r.prompt_id) else {
            return false;
        };
        if let Some(target_id) = prompt_id
            && target_id != 0
            && target_id != active_id
        {
            return false;
        }
        self.trusted_prompt.active = None;
        self.trusted_prompt.was_armed = false;
        self.trusted_prompt.hovered_button = None;
        self.trusted_prompt.last_decision = Some((active_id, TrustedPromptDecision::Dismissed));
        self.set_cursor_shape(CursorShape::Arrow);
        self.mark_full_dirty();
        true
    }

    /// Consumes and returns the latest `(prompt_id, TrustedPromptDecision)` for broker polling.
    pub fn poll_trusted_prompt_decision(&mut self) -> Option<(u64, TrustedPromptDecision)> {
        self.trusted_prompt.take_decision()
    }

    /// Updates the monotonic millisecond clock used for the 800 ms anti-clickjacking arming delay.
    ///
    /// Calls `mark_full_dirty()` on arming transitions (`!was_armed && is_armed`) and while the
    /// countdown progress bar is visibly advancing.
    pub fn set_trusted_prompt_clock_ms(&mut self, now_ms: u64) -> bool {
        let prev_ms = self.trusted_prompt.now_ms;
        self.trusted_prompt.now_ms = now_ms;
        if !self.trusted_prompt.is_active() {
            return false;
        }
        let was_armed = self.trusted_prompt.was_armed;
        let is_armed = self.trusted_prompt.is_armed(now_ms);
        if !was_armed && is_armed {
            self.trusted_prompt.was_armed = true;
            self.mark_full_dirty();
            return true;
        }
        if !is_armed && now_ms > prev_ms {
            self.mark_full_dirty();
            return true;
        }
        false
    }

    /// Returns `true` when the active trusted prompt is still in its 800 ms arming countdown.
    pub(super) const fn trusted_prompt_needs_arming_tick(&self) -> bool {
        self.trusted_prompt.is_active() && !self.trusted_prompt.was_armed
    }

    /// Advances the trusted prompt arming clock by `dt_ms` milliseconds during compositor ticks.
    pub(super) fn tick_trusted_prompt(&mut self, dt_ms: u32) -> bool {
        let next = self
            .trusted_prompt
            .now_ms
            .saturating_add(u64::from(dt_ms.max(1)));
        self.set_trusted_prompt_clock_ms(next)
    }

    /// Returns the centered dialog card rectangle of the active trusted prompt, if any.
    pub fn trusted_prompt_card_rect(&self) -> Option<Rect> {
        self.trusted_prompt
            .active
            .as_ref()
            .map(|req| TrustedPromptLayout::compute(self, req).card)
    }

    /// Returns the interactive hit rectangle of the `Allow` or `Deny` button when a prompt is open.
    pub fn trusted_prompt_button_rect(&self, button: TrustedPromptButton) -> Option<Rect> {
        let req = self.trusted_prompt.active.as_ref()?;
        let layout = TrustedPromptLayout::compute(self, req);
        Some(match button {
            TrustedPromptButton::Allow => layout.allow_btn,
            TrustedPromptButton::Deny => layout.deny_btn,
        })
    }

    /// Processes a normalized [`InputEvent`] tagged with explicit [`InputOrigin`] provenance.
    ///
    /// While a trusted system prompt is active, ALL events are consumed modally, and decisions
    /// are accepted strictly from [`InputOrigin::Hardware`] (all [`InputOrigin::Synthetic`]
    /// events are ignored).
    pub fn handle_input_with_origin(
        &mut self,
        event: InputEvent,
        origin: InputOrigin,
    ) -> Vec<DesktopOutcome> {
        if self.has_trusted_prompt() {
            self.handle_trusted_prompt_input(event, origin);
            return Vec::new();
        }
        self.handle_input(event)
    }

    pub(super) fn handle_trusted_prompt_input(&mut self, event: InputEvent, origin: InputOrigin) {
        // Security guarantee: NEVER accept Synthetic events for trusted system prompt interaction.
        if !origin.is_hardware() {
            return;
        }
        let Some(req) = self.trusted_prompt.active.as_ref() else {
            return;
        };
        let prompt_id = req.prompt_id;
        let layout = TrustedPromptLayout::compute(self, req);
        let armed = self.trusted_prompt.is_armed(self.trusted_prompt.now_ms);

        match event {
            InputEvent::PointerMoveAbs { x_norm, y_norm } => {
                let max_x = self.surface.width().saturating_sub(1);
                let max_y = self.surface.height().saturating_sub(1);
                let px = ((u64::from(x_norm.min(ABS_MAX)) * u64::from(max_x)) / u64::from(ABS_MAX))
                    as i32;
                let py = ((u64::from(y_norm.min(ABS_MAX)) * u64::from(max_y)) / u64::from(ABS_MAX))
                    as i32;
                self.update_trusted_prompt_pointer(px, py, &layout, armed);
            }
            InputEvent::PointerMoveRel { dx, dy } => {
                let max_x = self.surface.width().saturating_sub(1) as i32;
                let max_y = self.surface.height().saturating_sub(1) as i32;
                let px = self.pointer.x.saturating_add(dx).clamp(0, max_x);
                let py = self.pointer.y.saturating_add(dy).clamp(0, max_y);
                self.update_trusted_prompt_pointer(px, py, &layout, armed);
            }
            InputEvent::PointerButton {
                button: MouseButton::Left,
                pressed: true,
            } => {
                self.pointer.left_down = true;
                self.pointer.visible = true;
                self.super_tap_clean = false;
                self.cursor_only_dirty = true;
                let (px, py) = (self.pointer.x, self.pointer.y);
                if layout.deny_btn.contains_point(px, py) {
                    self.resolve_trusted_prompt(prompt_id, TrustedPromptDecision::Denied);
                } else if layout.allow_btn.contains_point(px, py) && armed {
                    self.resolve_trusted_prompt(prompt_id, TrustedPromptDecision::Approved);
                }
            }
            InputEvent::PointerButton {
                button: MouseButton::Left,
                pressed: false,
            } => {
                self.pointer.left_down = false;
            }
            InputEvent::PointerButton { pressed: true, .. } => {
                self.pointer.visible = true;
                self.super_tap_clean = false;
                self.cursor_only_dirty = true;
            }
            InputEvent::PointerButton { pressed: false, .. }
            | InputEvent::PointerScroll { .. }
            | InputEvent::PointerScrollH { .. } => {}
            InputEvent::Key { code, pressed } => {
                // Track modifier releases cleanly so keys never stick, while suppressing every
                // shell/global shortcut (`Super`, `Alt+Tab`, Control Center, Mission Control, etc.).
                self.super_tap_clean = false;
                match code {
                    KEY_LEFTSHIFT | KEY_RIGHTSHIFT => self.modifiers.shift = pressed,
                    KEY_LEFTCTRL | KEY_RIGHTCTRL => self.modifiers.ctrl = pressed,
                    KEY_LEFTALT => self.modifiers.alt = pressed,
                    KEY_RIGHTALT => self.modifiers.altgr = pressed,
                    KEY_LEFTMETA | KEY_RIGHTMETA => self.modifiers.meta = pressed,
                    KEY_ESC if pressed => {
                        self.resolve_trusted_prompt(prompt_id, TrustedPromptDecision::Denied);
                    }
                    KEY_ENTER | KEY_KPENTER if pressed && armed => {
                        self.resolve_trusted_prompt(prompt_id, TrustedPromptDecision::Approved);
                    }
                    _ => {}
                }
            }
        }
    }

    fn update_trusted_prompt_pointer(
        &mut self,
        px: i32,
        py: i32,
        layout: &TrustedPromptLayout,
        armed: bool,
    ) {
        let moved = !self.pointer.visible || self.pointer.x != px || self.pointer.y != py;
        self.pointer.x = px;
        self.pointer.y = py;
        self.pointer.visible = true;
        if moved {
            self.cursor_only_dirty = true;
        }
        let next_hover = if layout.deny_btn.contains_point(px, py) {
            Some(TrustedPromptButton::Deny)
        } else if layout.allow_btn.contains_point(px, py) {
            Some(TrustedPromptButton::Allow)
        } else {
            None
        };
        let next_cursor = match next_hover {
            Some(TrustedPromptButton::Deny) => CursorShape::Hand,
            Some(TrustedPromptButton::Allow) if armed => CursorShape::Hand,
            _ => CursorShape::Arrow,
        };
        self.set_cursor_shape(next_cursor);
        if next_hover != self.trusted_prompt.hovered_button {
            self.trusted_prompt.hovered_button = next_hover;
            self.mark_full_dirty();
        }
    }

    fn resolve_trusted_prompt(&mut self, prompt_id: u64, decision: TrustedPromptDecision) {
        self.trusted_prompt.active = None;
        self.trusted_prompt.was_armed = false;
        self.trusted_prompt.hovered_button = None;
        self.trusted_prompt.last_decision = Some((prompt_id, decision));
        self.set_cursor_shape(CursorShape::Arrow);
        self.mark_full_dirty();
    }

    /// Paints the full-screen dimmed frosted backdrop and centered Aurora Forge v5 Trusted System
    /// Prompt dialog directly onto `self.surface`, strictly before `finish_full_render_cursor()`.
    pub(super) fn render_trusted_prompt(&mut self) {
        let Some(req) = self.trusted_prompt.active.clone() else {
            return;
        };
        let layout = TrustedPromptLayout::compute(self, &req);
        let s = u32::from(self.scale_pct);
        let pal = self.shell_palette();
        let clip = self.surface.bounds();
        let now_ms = self.trusted_prompt.now_ms;
        let armed = self.trusted_prompt.is_armed(now_ms);
        let remaining_ms = self.trusted_prompt.remaining_arming_ms(now_ms);
        let hovered = self.trusted_prompt.hovered_button;
        let has_egress_warn = req
            .detail_lines
            .iter()
            .any(|line| is_warning_detail_line(line));

        // 1. Full-screen dimmed frosted modal scrim (obscures every client window and overlay).
        let scrim = if self.a11y.high_contrast {
            if self.theme == ThemeMode::Dark {
                Color::rgba(0x00, 0x00, 0x00, 224)
            } else {
                Color::rgba(0x10, 0x18, 0x28, 200)
            }
        } else if self.theme == ThemeMode::Dark {
            Color::rgba(0x06, 0x09, 0x10, 178)
        } else {
            Color::rgba(0x0F, 0x17, 0x2A, 132)
        };
        let scrim_argb = scrim.to_argb_u32();
        for px in self.surface.pixels_mut() {
            *px = blend_argb_over_opaque(scrim_argb, *px);
        }

        // 2. Centered Aurora Forge v5 frosted glass dialog card.
        let radius = dp(16, s);
        draw_frosted_card(self, layout.card, radius, ShadowElevation::Floating);
        let security_accent = if has_egress_warn {
            pal.warn
        } else {
            match req.kind {
                TrustedPromptKind::Approval => pal.accent,
                TrustedPromptKind::Pairing => pal.telemetry_cyan,
                TrustedPromptKind::Permission => pal.success,
            }
        };
        fill_rounded_rect_corners(
            &mut self.surface,
            layout.header_stripe,
            [radius, radius, 0, 0],
            security_accent,
            clip,
        );
        let bw = if self.a11y.high_contrast { 2 } else { 1 };
        stroke_rounded_rect(
            &mut self.surface,
            layout.card,
            radius,
            bw,
            security_accent,
            clip,
        );

        // 3. Shield emblem badge + eyebrow + bold title.
        let icon_bg = security_accent.with_alpha(if pal.is_light() { 34 } else { 46 });
        fill_rounded_rect_clipped(&mut self.surface, layout.icon_box, dp(10, s), icon_bg, clip);
        stroke_rounded_rect(
            &mut self.surface,
            layout.icon_box,
            dp(10, s),
            1,
            security_accent.with_alpha(150),
            clip,
        );
        draw_centered_icon(
            self,
            layout.icon_box,
            req.kind.icon(),
            dp(22, s),
            security_accent,
        );

        let eyebrow = format!("TRUSTED SYSTEM PROMPT  |  {}", req.kind.badge_label());
        draw_vcentered(
            self,
            layout.eyebrow_rect,
            layout.eyebrow_rect.x,
            FontWeight::Bold,
            dp(10, s),
            security_accent,
            &eyebrow,
        );
        draw_vcentered(
            self,
            layout.title_rect,
            layout.title_rect.x,
            FontWeight::Bold,
            dp(16, s),
            pal.text_primary,
            &req.title,
        );

        // 4. Actor badge (left) and SHA-256 digest badge (right).
        self.render_trusted_meta_row(&layout, &req, &pal, s, clip);

        // 5. Recessed OS-verified action summary + detail lines box.
        let inner_bg = if pal.is_light() {
            pal.window_bg.darken(8)
        } else {
            pal.window_bg.darken(28)
        };
        let box_r = dp(10, s);
        fill_rounded_rect_clipped(&mut self.surface, layout.facts_box, box_r, inner_bg, clip);
        stroke_rounded_rect(
            &mut self.surface,
            layout.facts_box,
            box_r,
            1,
            pal.border_inactive,
            clip,
        );
        draw_vcentered(
            self,
            layout.summary_rect,
            layout.summary_rect.x,
            FontWeight::Bold,
            dp(13, s),
            pal.text_primary,
            &req.action_summary,
        );
        let detail_px = dp(12, s);
        for (idx, line) in req
            .detail_lines
            .iter()
            .take(layout.visible_details)
            .enumerate()
        {
            let row_y = layout.detail_y0 + (idx as u32 * layout.detail_row_h) as i32;
            if row_y + layout.detail_row_h as i32 > layout.facts_box.bottom() - dp(4, s) as i32 {
                break;
            }
            let row_rect = Rect::new(
                layout.summary_rect.x,
                row_y,
                layout.summary_rect.w,
                layout.detail_row_h,
            );
            let warn = is_warning_detail_line(line);
            let fg = if warn { pal.warn } else { pal.text_secondary };
            let _ = self.typography.draw_text(
                &mut self.surface,
                FontFamily::Mono,
                detail_px,
                row_rect.x,
                row_rect.y
                    + self
                        .typography
                        .vertical_center_y(FontFamily::Mono, detail_px, 0, row_rect.h)
                        as i32,
                fg,
                line,
                Some(row_rect),
            );
        }

        // 6. Visually separated untrusted `agent_reason` box (explicitly prefixed "Agent states: ").
        if let (Some(reason_rect), Some(reason)) = (layout.reason_box, req.agent_reason.as_deref())
        {
            let reason_bg = pal.warn.with_alpha(if pal.is_light() { 20 } else { 24 });
            let reason_r = dp(8, s);
            fill_rounded_rect_clipped(&mut self.surface, reason_rect, reason_r, reason_bg, clip);
            stroke_rounded_rect(
                &mut self.surface,
                reason_rect,
                reason_r,
                1,
                pal.warn.with_alpha(120),
                clip,
            );
            let bar = Rect::new(reason_rect.x, reason_rect.y, dp(4, s), reason_rect.h);
            fill_rounded_rect_corners(
                &mut self.surface,
                bar,
                [reason_r, 0, 0, reason_r],
                pal.warn,
                clip,
            );
            let label_rect = Rect::new(
                reason_rect.x + dp(12, s) as i32,
                reason_rect.y + dp(5, s) as i32,
                reason_rect.w.saturating_sub(dp(20, s)),
                dp(15, s),
            );
            draw_vcentered(
                self,
                label_rect,
                label_rect.x,
                FontWeight::Bold,
                dp(10, s),
                pal.warn,
                "UNTRUSTED AGENT RATIONALE",
            );
            let body_rect = Rect::new(
                label_rect.x,
                label_rect.bottom() + dp(2, s) as i32,
                label_rect.w,
                reason_rect
                    .bottom()
                    .saturating_sub(label_rect.bottom() + dp(6, s) as i32)
                    .max(14) as u32,
            );
            let prefixed = format!("Agent states: {reason}");
            draw_vcentered(
                self,
                body_rect,
                body_rect.x,
                FontWeight::Regular,
                dp(12, s),
                pal.text_secondary,
                &prefixed,
            );
        }

        // 7. Footer: security hold hint + Deny button + arming/armed Allow button.
        let hint_text = if armed {
            String::from("Esc to deny  |  Enter to allow")
        } else {
            let tenths = remaining_ms.div_ceil(100);
            format!("Security hold... {}.{}s", tenths / 10, tenths % 10)
        };
        draw_vcentered(
            self,
            layout.footer_hint,
            layout.footer_hint.x,
            FontWeight::Medium,
            dp(11, s),
            if armed { pal.text_muted } else { pal.warn },
            &hint_text,
        );

        self.render_trusted_button(
            layout.deny_btn,
            &req.deny_label,
            false,
            true,
            hovered == Some(TrustedPromptButton::Deny),
            0,
            &pal,
            s,
            clip,
        );
        let allow_text = if armed {
            req.allow_label.as_str()
        } else {
            "Wait..."
        };
        let elapsed_ms = TrustedPromptState::ARMING_DELAY_MS.saturating_sub(remaining_ms);
        self.render_trusted_button(
            layout.allow_btn,
            allow_text,
            true,
            armed,
            armed && hovered == Some(TrustedPromptButton::Allow),
            if armed {
                TrustedPromptState::ARMING_DELAY_MS
            } else {
                elapsed_ms
            },
            &pal,
            s,
            clip,
        );
    }

    fn render_trusted_meta_row(
        &mut self,
        layout: &TrustedPromptLayout,
        req: &TrustedPromptRequest,
        pal: &ShellPalette,
        scale: u32,
        clip: Rect,
    ) {
        let pill_r = dp(6, scale);
        let px_sz = dp(11, scale);
        let pad_x = dp(8, scale);

        let actor_text = format!("Actor: {}", req.actor);
        let digest_text = if req.digest_short.is_empty() {
            String::new()
        } else {
            format!("SHA-256: {}", req.digest_short)
        };

        let digest_w = if digest_text.is_empty() {
            0
        } else {
            let (tw, _) = self
                .typography
                .measure_text(FontFamily::Mono, px_sz, &digest_text);
            (tw + pad_x * 2).min(layout.meta_row.w / 2)
        };
        let actor_max_w = if digest_w > 0 {
            layout.meta_row.w.saturating_sub(digest_w + dp(8, scale))
        } else {
            layout.meta_row.w
        };
        let (aw, _) = self
            .typography
            .measure_text(FontFamily::Sans, px_sz, &actor_text);
        let actor_w = (aw + pad_x * 2).min(actor_max_w);
        let actor_rect = Rect::new(
            layout.meta_row.x,
            layout.meta_row.y,
            actor_w,
            layout.meta_row.h,
        );
        fill_rounded_rect_clipped(&mut self.surface, actor_rect, pill_r, pal.capsule_bg, clip);
        stroke_rounded_rect(
            &mut self.surface,
            actor_rect,
            pill_r,
            1,
            pal.border_inactive,
            clip,
        );
        draw_vcentered(
            self,
            actor_rect,
            actor_rect.x + pad_x as i32,
            FontWeight::Medium,
            px_sz,
            pal.text_secondary,
            &actor_text,
        );

        if digest_w > 0 {
            let digest_rect = Rect::new(
                layout.meta_row.right() - digest_w as i32,
                layout.meta_row.y,
                digest_w,
                layout.meta_row.h,
            );
            fill_rounded_rect_clipped(
                &mut self.surface,
                digest_rect,
                pill_r,
                pal.accent_subtle,
                clip,
            );
            stroke_rounded_rect(
                &mut self.surface,
                digest_rect,
                pill_r,
                1,
                pal.accent.with_alpha(120),
                clip,
            );
            let ty = digest_rect.y
                + self
                    .typography
                    .vertical_center_y(FontFamily::Mono, px_sz, 0, digest_rect.h)
                    as i32;
            let _ = self.typography.draw_text(
                &mut self.surface,
                FontFamily::Mono,
                px_sz,
                digest_rect.x + pad_x as i32,
                ty,
                pal.text_primary,
                &digest_text,
                Some(digest_rect),
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_trusted_button(
        &mut self,
        rect: Rect,
        label: &str,
        is_allow: bool,
        enabled: bool,
        hovered: bool,
        arming_elapsed_ms: u64,
        pal: &ShellPalette,
        scale: u32,
        clip: Rect,
    ) {
        let r = dp(8, scale);
        let (bg, border, fg) = if is_allow {
            if !enabled {
                (pal.capsule_bg, pal.border_inactive, pal.text_muted)
            } else if hovered {
                (pal.accent_hover, pal.accent_hover, Color::WHITE)
            } else {
                (pal.accent, pal.accent, Color::WHITE)
            }
        } else if hovered {
            (pal.danger, pal.danger, Color::WHITE)
        } else {
            (
                pal.danger.with_alpha(if pal.is_light() { 22 } else { 32 }),
                pal.danger.with_alpha(170),
                if pal.is_light() {
                    pal.danger
                } else {
                    pal.text_primary
                },
            )
        };
        fill_rounded_rect_clipped(&mut self.surface, rect, r, bg, clip);
        stroke_rounded_rect(&mut self.surface, rect, r, 1, border, clip);

        // Animated countdown fill strip along the bottom edge of Allow while arming (0..800 ms).
        if is_allow && !enabled && rect.w > 4 {
            let bar_h = dp(3, scale);
            let frac_w = ((u64::from(rect.w)
                .saturating_mul(arming_elapsed_ms.min(TrustedPromptState::ARMING_DELAY_MS)))
                / TrustedPromptState::ARMING_DELAY_MS) as u32;
            if frac_w > 0 {
                let bar = Rect::new(rect.x, rect.bottom() - bar_h as i32, frac_w, bar_h);
                fill_rounded_rect_corners(&mut self.surface, bar, [0, 0, r, r], pal.accent, clip);
            }
        }

        let px_sz = dp(13, scale);
        let (tw, _) = self.typography.measure_text(FontFamily::Sans, px_sz, label);
        let tx = rect.x + (rect.w.saturating_sub(tw) / 2) as i32;
        let ty = rect.y
            + self
                .typography
                .vertical_center_y(FontFamily::Sans, px_sz, 0, rect.h) as i32;
        draw_text_w(
            &mut self.surface,
            &mut self.typography,
            FontWeight::Bold,
            px_sz,
            tx,
            ty,
            fg,
            label,
            Some(rect),
        );
    }
}

fn is_warning_detail_line(line: &str) -> bool {
    const KEYS: [&str; 5] = ["warning", "external", "egress", "overwrite", "danger"];
    let h = line.as_bytes();
    KEYS.iter().any(|k| {
        let n = k.as_bytes();
        n.len() <= h.len() && h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
    })
}
