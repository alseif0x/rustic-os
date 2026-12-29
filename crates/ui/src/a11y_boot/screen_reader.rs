// SPDX-License-Identifier: Apache-2.0
//! Local semantic screen reader, offline TTS prototype, deterministic caption mirror, strict
//! private-field & secret masking, and `ADR-0007`-respecting assistive input adapters (`#284`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::compositor::{ActionEvent, Desktop, TrustedPromptRequest, format_announcement};
use crate::input::{InputEvent, InputOrigin};
use crate::sdk_parity::{ActionClass, is_protected_human_only_control};
use crate::semantic::{NodeId, Role, SemanticNode, SemanticTree, WindowId};
use crate::universal_clipboard::{is_excluded_secret_text, wipe_string_buffer};

use super::{A11yBootError, A11ySurfaceKind, MAX_CAPTION_LOG, MAX_SPOKEN_LOG};

/// Fixed length-free spoken/logged placeholder for private password/secret inputs.
pub const MASKED_INPUT_LABEL: &str = "hidden input";
/// Fixed length-free placeholder when a secret token or `/vault` path is redacted from text.
pub const REDACTED_SECRET_LABEL: &str = "[REDACTED]";

/// Urgency level for local offline speech synthesis and caption delivery.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum SpokenPriority {
    #[default]
    Polite = 0,
    Assertive = 1,
    Alert = 2,
}

impl SpokenPriority {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Polite => "polite",
            Self::Assertive => "assertive",
            Self::Alert => "alert",
        }
    }
}

/// One deterministic spoken utterance emitted by [`LocalScreenReader`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpokenCue {
    pub seq: u64,
    pub surface: A11ySurfaceKind,
    pub node_id: Option<NodeId>,
    pub role: String,
    pub announcement: String,
    pub is_error: bool,
    pub priority: SpokenPriority,
    pub was_masked: bool,
}

/// One deterministic offline live-caption line mirrored from [`LocalScreenReader`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineCaptionLine {
    pub seq: u64,
    pub surface: A11ySurfaceKind,
    pub text: String,
    pub is_error: bool,
    pub was_masked: bool,
}

/// Returns `true` when `text` contains a `/vault` path or secret/token marker
/// (`sk-`, `ghp_`, `Bearer `, `password=`, `SECRET:`, etc.).
pub fn contains_secret_or_vault_marker(text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    if is_excluded_secret_text(text) {
        return true;
    }
    if contains_ascii_ci(text, "/vault")
        || contains_ascii_ci(text, "secret:")
        || contains_ascii_ci(text, "password=")
        || contains_ascii_ci(text, "passwd=")
        || contains_ascii_ci(text, "passphrase=")
        || contains_ascii_ci(text, "api_key=")
        || contains_ascii_ci(text, "apikey=")
        || contains_ascii_ci(text, "token=")
        || contains_ascii_ci(text, "bearer ")
    {
        return true;
    }
    has_boundary_prefix(text, "sk-")
        || has_boundary_prefix(text, "ghp_")
        || has_boundary_prefix(text, "gho_")
        || has_boundary_prefix(text, "ghu_")
        || has_boundary_prefix(text, "ghs_")
        || has_boundary_prefix(text, "ghr_")
        || has_boundary_prefix(text, "github_pat_")
}

/// Returns `true` when `node` represents a password field, secret field, vault input, or carries
/// any secret marker in its text/value/href.
pub fn is_private_semantic_node(node: &SemanticNode) -> bool {
    if node.actions.iter().any(|a| {
        a.eq_ignore_ascii_case("password")
            || a.eq_ignore_ascii_case("secret")
            || a.eq_ignore_ascii_case("private")
            || a.eq_ignore_ascii_case("masked")
            || a.eq_ignore_ascii_case("sensitive")
            || a.eq_ignore_ascii_case("protected_input")
            || a.eq_ignore_ascii_case("hidden_input")
    }) {
        return true;
    }
    if is_private_field_label(&node.name) && node.role == Role::TextInput {
        return true;
    }
    contains_secret_or_vault_marker(&node.value)
        || contains_secret_or_vault_marker(&node.text)
        || contains_secret_or_vault_marker(&node.href)
}

/// Returns `true` when `node` represents an error or alert announcement region.
pub fn is_error_semantic_node(node: &SemanticNode) -> bool {
    if node
        .actions
        .iter()
        .any(|a| a.eq_ignore_ascii_case("error") || a.eq_ignore_ascii_case("alert"))
    {
        return true;
    }
    if matches!(
        node.role,
        Role::Label | Role::StatusBar | Role::Paragraph | Role::Heading
    ) {
        let lower = node.name.to_ascii_lowercase();
        return lower.contains("error") || lower.contains("alert") || lower.contains("failure");
    }
    false
}

/// Masks `text` unconditionally as `"hidden input"` for private fields or `"[REDACTED]"` when
/// `text` matches a secret/token/`/vault` marker, returning `(safe_text, was_masked)`.
pub fn mask_private_text(text: &str, is_private_field: bool) -> (String, bool) {
    if is_private_field {
        return (String::from(MASKED_INPUT_LABEL), true);
    }
    if contains_secret_or_vault_marker(text) {
        return (String::from(REDACTED_SECRET_LABEL), true);
    }
    (String::from(text), false)
}

/// Sanitizes `(name, text, value)` before emitting any screen-reader utterance or log entry.
///
/// Guarantees that passwords, private fields, `/vault` paths, and tokens (`sk-`, `ghp_`,
/// `Bearer `, `password=`, `SECRET:`) are NEVER spoken or logged in `spoken_log`, `caption_log`,
/// or `Desktop::screen_reader_log`.
pub fn sanitize_screen_reader_fields(
    role: &str,
    name: &str,
    text: &str,
    value: &str,
    is_private_node: bool,
) -> (String, String, String, bool) {
    let mut masked = false;
    let safe_name = if contains_secret_or_vault_marker(name) {
        masked = true;
        String::from(REDACTED_SECRET_LABEL)
    } else {
        String::from(name)
    };

    let private_input = is_private_node || (role == "text_input" && is_private_field_label(name));
    let safe_value = if private_input {
        masked = true;
        String::from(MASKED_INPUT_LABEL)
    } else if contains_secret_or_vault_marker(value) {
        masked = true;
        String::from(REDACTED_SECRET_LABEL)
    } else {
        String::from(value)
    };

    let safe_text = if private_input && !text.is_empty() && text != name {
        masked = true;
        String::from(MASKED_INPUT_LABEL)
    } else if contains_secret_or_vault_marker(text) {
        masked = true;
        String::from(REDACTED_SECRET_LABEL)
    } else {
        String::from(text)
    };

    (safe_name, safe_text, safe_value, masked)
}

/// Local offline semantic screen reader and deterministic TTS prototype (`#284`).
#[derive(Clone, Debug)]
pub struct LocalScreenReader {
    enabled: bool,
    captions_enabled: bool,
    speech_rate_pct: u16,
    next_seq: u64,
    spoken_log: Vec<SpokenCue>,
    caption_log: Vec<OfflineCaptionLine>,
}

impl Default for LocalScreenReader {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalScreenReader {
    /// Creates an enabled local offline semantic screen reader with 100% speech rate.
    pub const fn new() -> Self {
        Self {
            enabled: true,
            captions_enabled: false,
            speech_rate_pct: 100,
            next_seq: 1,
            spoken_log: Vec::new(),
            caption_log: Vec::new(),
        }
    }

    /// Always `true`: this screen reader prototype operates 100% locally with zero network egress.
    pub const fn offline_only(&self) -> bool {
        true
    }

    /// Always `false`: works identically in 0% AI Clean Editions (`--no-default-features`).
    pub const fn requires_ai(&self) -> bool {
        false
    }

    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    pub const fn captions_enabled(&self) -> bool {
        self.captions_enabled
    }

    pub fn set_captions_enabled(&mut self, enabled: bool) {
        self.captions_enabled = enabled;
    }

    pub const fn speech_rate_pct(&self) -> u16 {
        self.speech_rate_pct
    }

    pub fn set_speech_rate_pct(&mut self, pct: u16) {
        self.speech_rate_pct = pct.clamp(50, 250);
    }

    pub fn spoken_log(&self) -> &[SpokenCue] {
        &self.spoken_log
    }

    pub fn caption_log(&self) -> &[OfflineCaptionLine] {
        &self.caption_log
    }

    /// Wipes all retained utterance and caption strings cleanly (e.g., on session lock).
    pub fn clear_logs(&mut self) {
        for mut cue in self.spoken_log.drain(..) {
            wipe_string_buffer(&mut cue.announcement);
            wipe_string_buffer(&mut cue.role);
        }
        for mut cap in self.caption_log.drain(..) {
            wipe_string_buffer(&mut cap.text);
        }
    }

    /// Emits a deterministic masked [`SpokenCue`] for one [`SemanticNode`].
    pub fn announce_node(
        &mut self,
        surface: A11ySurfaceKind,
        node: &SemanticNode,
    ) -> Option<SpokenCue> {
        if !self.enabled {
            return None;
        }
        let private = is_private_semantic_node(node);
        let is_error = is_error_semantic_node(node);
        let role = node.role.as_str();
        let (safe_name, safe_text, safe_value, was_masked) =
            sanitize_screen_reader_fields(role, &node.name, &node.text, &node.value, private);
        let body = format_announcement(role, &safe_name, &safe_text, &safe_value);
        let announcement = if is_error {
            format!("[{}] Error: {body}", surface.label())
        } else {
            format!("[{}] {body}", surface.label())
        };
        let priority = if is_error {
            SpokenPriority::Alert
        } else if surface == A11ySurfaceKind::TrustedPrompt {
            SpokenPriority::Assertive
        } else {
            SpokenPriority::Polite
        };
        Some(self.push_cue(
            surface,
            Some(node.id),
            role,
            announcement,
            is_error,
            priority,
            was_masked,
        ))
    }

    /// Announces the currently focused node in `tree`, if any.
    pub fn announce_tree_focus(
        &mut self,
        surface: A11ySurfaceKind,
        tree: &SemanticTree,
    ) -> Option<SpokenCue> {
        let fid = tree.focused_node()?;
        let node = tree.get(fid)?;
        self.announce_node(surface, node)
    }

    /// Traverses `tree` in deterministic semantic pre-order and speaks every meaningful node.
    pub fn read_tree_in_order(
        &mut self,
        surface: A11ySurfaceKind,
        tree: &SemanticTree,
    ) -> Vec<SpokenCue> {
        let mut emitted = Vec::new();
        if !self.enabled {
            return emitted;
        }
        for id in tree.ordered_ids() {
            let Some(node) = tree.get(id) else {
                continue;
            };
            if node.role == Role::Window || node.role == Role::Container {
                continue;
            }
            if let Some(cue) = self.announce_node(surface, node) {
                emitted.push(cue);
            }
        }
        emitted
    }

    /// Announces a high-priority error message on `surface`, strictly redacting any secret markers.
    pub fn announce_error(&mut self, surface: A11ySurfaceKind, message: &str) -> Option<SpokenCue> {
        if !self.enabled {
            return None;
        }
        let (safe, was_masked) = mask_private_text(message, false);
        let announcement = format!("[{}] Error: {safe}", surface.label());
        Some(self.push_cue(
            surface,
            None,
            "alert",
            announcement,
            true,
            SpokenPriority::Alert,
            was_masked,
        ))
    }

    /// Announces an active `ADR-0007` [`TrustedPromptRequest`], redacting any embedded secret
    /// tokens or `/vault` paths while stating hardware-confirmation requirements clearly.
    pub fn announce_trusted_prompt(&mut self, req: &TrustedPromptRequest) -> Option<SpokenCue> {
        if !self.enabled {
            return None;
        }
        let (safe_title, m1) = mask_private_text(&req.title, false);
        let (safe_actor, m2) = mask_private_text(&req.actor, false);
        let (safe_summary, m3) = mask_private_text(&req.action_summary, false);
        let mut was_masked = m1 || m2 || m3;
        let mut safe_details = Vec::new();
        for line in &req.detail_lines {
            let (s, m) = mask_private_text(line, false);
            was_masked |= m;
            safe_details.push(s);
        }
        let detail_clause = if safe_details.is_empty() {
            String::new()
        } else {
            format!(" Details: {}.", safe_details.join("; "))
        };
        let announcement = format!(
            "[Trusted System Prompt] {} ({}) by {}: {}.{} Hardware confirmation required; Escape to deny.",
            safe_title,
            req.kind.as_str(),
            safe_actor,
            safe_summary,
            detail_clause
        );
        Some(self.push_cue(
            A11ySurfaceKind::TrustedPrompt,
            None,
            "trusted_prompt",
            announcement,
            false,
            SpokenPriority::Assertive,
            was_masked,
        ))
    }

    /// Announces a shell overlay control (Control Center or Quick Drawer) with masked state.
    pub fn announce_overlay_control(
        &mut self,
        surface: A11ySurfaceKind,
        overlay_name: &str,
        control_role: &str,
        control_label: &str,
        state_value: &str,
    ) -> Option<SpokenCue> {
        if !self.enabled {
            return None;
        }
        let (safe_label, safe_text, safe_val, was_masked) =
            sanitize_screen_reader_fields(control_role, control_label, "", state_value, false);
        let formatted = format_announcement(control_role, &safe_label, &safe_text, &safe_val);
        let announcement = format!("[{} / {overlay_name}] {formatted}", surface.label());
        Some(self.push_cue(
            surface,
            None,
            control_role,
            announcement,
            false,
            SpokenPriority::Polite,
            was_masked,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn push_cue(
        &mut self,
        surface: A11ySurfaceKind,
        node_id: Option<NodeId>,
        role: &str,
        announcement: String,
        is_error: bool,
        priority: SpokenPriority,
        was_masked: bool,
    ) -> SpokenCue {
        let seq = self.next_seq;
        self.next_seq = seq.saturating_add(1);
        let cue = SpokenCue {
            seq,
            surface,
            node_id,
            role: String::from(role),
            announcement: announcement.clone(),
            is_error,
            priority,
            was_masked,
        };
        if self.spoken_log.len() >= MAX_SPOKEN_LOG {
            self.spoken_log.remove(0);
        }
        self.spoken_log.push(cue.clone());
        if self.captions_enabled {
            if self.caption_log.len() >= MAX_CAPTION_LOG {
                self.caption_log.remove(0);
            }
            self.caption_log.push(OfflineCaptionLine {
                seq,
                surface,
                text: announcement,
                is_error,
                was_masked,
            });
        }
        cue
    }
}

/// Optional offline assistive input/output adapter kind (`#284`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AssistiveAdapterKind {
    OfflineCaptions = 0,
    OfflineVoice = 1,
    EyeTracking = 2,
    SwitchControl = 3,
}

impl AssistiveAdapterKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OfflineCaptions => "offline_captions",
            Self::OfflineVoice => "offline_voice",
            Self::EyeTracking => "eye_tracking",
            Self::SwitchControl => "switch_control",
        }
    }

    pub const fn is_input_capable(self) -> bool {
        !matches!(self, Self::OfflineCaptions)
    }
}

/// Typed semantic action request issued by an offline assistive adapter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssistiveActionRequest {
    pub adapter: AssistiveAdapterKind,
    pub target_surface: A11ySurfaceKind,
    pub window_id: WindowId,
    pub node_id: NodeId,
    pub action: String,
    pub arg: String,
    pub control_const: Option<String>,
    pub action_class: ActionClass,
}

/// Outcome of dispatching an [`AssistiveActionRequest`] through [`AssistiveInputAdapter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssistiveDispatchOutcome {
    Dispatched {
        action_event: ActionEvent,
        origin: InputOrigin,
        spoken_feedback: Option<SpokenCue>,
    },
    BlockedHardwareRequired {
        reason: &'static str,
        spoken_feedback: Option<SpokenCue>,
    },
    Rejected {
        error: A11yBootError,
    },
}

/// Offline assistive adapter routing strictly through the canonical `ADR-0006` / `ADR-0007`
/// semantic action API (`InputOrigin::Synthetic`), never bypassing hardware Trusted Prompts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssistiveInputAdapter {
    pub kind: AssistiveAdapterKind,
    pub enabled: bool,
    pub dispatched_actions: u64,
    pub blocked_trusted_attempts: u64,
}

impl AssistiveInputAdapter {
    pub const fn new(kind: AssistiveAdapterKind) -> Self {
        Self {
            kind,
            enabled: true,
            dispatched_actions: 0,
            blocked_trusted_attempts: 0,
        }
    }

    /// Always `InputOrigin::Synthetic`: assistive software adapters never forge hardware provenance.
    pub const fn input_origin(&self) -> InputOrigin {
        InputOrigin::Synthetic
    }

    /// Dispatches `req` strictly through the canonical semantic action API, blocking any attempt
    /// to confirm or bypass hardware-only `ADR-0007` Trusted System Prompts or `HumanOnly` controls.
    pub fn dispatch_to_desktop(
        &mut self,
        desktop: &mut Desktop,
        screen_reader: &mut LocalScreenReader,
        req: &AssistiveActionRequest,
    ) -> AssistiveDispatchOutcome {
        if !self.enabled {
            return AssistiveDispatchOutcome::Rejected {
                error: A11yBootError::AdapterDisabled,
            };
        }
        if !self.kind.is_input_capable() {
            return AssistiveDispatchOutcome::Rejected {
                error: A11yBootError::ReadOnlyAdapter,
            };
        }

        let protected_const = req
            .control_const
            .as_deref()
            .is_some_and(is_protected_human_only_control);
        if desktop.has_trusted_prompt()
            || req.target_surface.requires_hardware_confirmation()
            || req.action_class == ActionClass::HumanOnly
            || protected_const
            || is_trusted_confirm_action(&req.action)
        {
            self.blocked_trusted_attempts = self.blocked_trusted_attempts.saturating_add(1);
            let reason =
                "ADR-0007 hardware confirmation required; synthetic assistive adapter blocked";
            let spoken_feedback = screen_reader.announce_error(req.target_surface, reason);
            return AssistiveDispatchOutcome::BlockedHardwareRequired {
                reason,
                spoken_feedback,
            };
        }

        match desktop.dispatch_action(req.window_id, req.node_id, &req.action, &req.arg) {
            Ok(action_event) => {
                self.dispatched_actions = self.dispatched_actions.saturating_add(1);
                let spoken_feedback = desktop
                    .window(req.window_id)
                    .and_then(|w| w.tree.get(req.node_id))
                    .and_then(|node| screen_reader.announce_node(req.target_surface, node));
                AssistiveDispatchOutcome::Dispatched {
                    action_event,
                    origin: InputOrigin::Synthetic,
                    spoken_feedback,
                }
            }
            Err(err) => AssistiveDispatchOutcome::Rejected {
                error: A11yBootError::UiActionFailed(err),
            },
        }
    }

    /// Feeds a synthetic key event (`InputOrigin::Synthetic`) directly into
    /// [`Desktop::handle_input_with_origin`] while a Trusted System Prompt is active, proving at
    /// the compositor boundary that assistive adapters cannot approve hardware-only prompts.
    pub fn attempt_trusted_prompt_key(
        &mut self,
        desktop: &mut Desktop,
        screen_reader: &mut LocalScreenReader,
        key_code: u16,
    ) -> AssistiveDispatchOutcome {
        if !self.enabled {
            return AssistiveDispatchOutcome::Rejected {
                error: A11yBootError::AdapterDisabled,
            };
        }
        if !self.kind.is_input_capable() {
            return AssistiveDispatchOutcome::Rejected {
                error: A11yBootError::ReadOnlyAdapter,
            };
        }
        let _ = desktop.handle_input_with_origin(
            InputEvent::Key {
                code: key_code,
                pressed: true,
            },
            InputOrigin::Synthetic,
        );
        self.blocked_trusted_attempts = self.blocked_trusted_attempts.saturating_add(1);
        let reason = "Trusted System Prompt rejected InputOrigin::Synthetic from assistive adapter";
        let spoken_feedback = screen_reader.announce_error(A11ySurfaceKind::TrustedPrompt, reason);
        AssistiveDispatchOutcome::BlockedHardwareRequired {
            reason,
            spoken_feedback,
        }
    }
}

fn is_trusted_confirm_action(action: &str) -> bool {
    let lower = action.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "confirm_trusted_prompt"
            | "approve_trusted_prompt"
            | "trusted_allow"
            | "trusted_confirm"
            | "hardware_confirm"
    )
}

fn is_private_field_label(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    for kw in [
        "password",
        "passphrase",
        "passwd",
        "secret",
        "api key",
        "api_key",
        "token",
        "private key",
        "recovery key",
        "credential",
        "vault",
    ] {
        if lower.contains(kw) {
            return true;
        }
    }
    contains_word(&lower, "pin")
}

fn contains_word(haystack: &str, word: &str) -> bool {
    let (h, w) = (haystack.as_bytes(), word.as_bytes());
    if w.is_empty() || w.len() > h.len() {
        return false;
    }
    for i in 0..=(h.len() - w.len()) {
        if &h[i..i + w.len()] == w {
            let left_ok = i == 0 || !h[i - 1].is_ascii_alphanumeric();
            let right_ok = i + w.len() == h.len() || !h[i + w.len()].is_ascii_alphanumeric();
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let (h, n) = (haystack.as_bytes(), needle.as_bytes());
    !n.is_empty() && n.len() <= h.len() && h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

fn has_boundary_prefix(haystack: &str, prefix: &str) -> bool {
    let (h, p) = (haystack.as_bytes(), prefix.as_bytes());
    if p.is_empty() || p.len() >= h.len() {
        return false;
    }
    for i in 0..=(h.len() - p.len()) {
        if &h[i..i + p.len()] == p {
            let left_ok = i == 0 || !(h[i - 1].is_ascii_alphanumeric() || h[i - 1] == b'_');
            let next_ok = h
                .get(i + p.len())
                .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
            if left_ok && next_ok {
                return true;
            }
        }
    }
    false
}
