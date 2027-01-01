// SPDX-License-Identifier: Apache-2.0
//! Keyboard modifier tracking, global shell shortcuts, semantic focus navigation,
//! clipboard shortcuts, and text-input editing for [`Desktop`].

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::input::{
    KEY_F4, KEY_F10, KEY_F11, KEY_LEFTMETA, KEY_RIGHTMETA, KeyKind, is_es_altgr_code,
    translate_key_seq,
};
use crate::semantic::{Role, SemanticNode, WindowId};

use super::*;

impl Desktop {
    /// Advances software typematic key-repeat (`400 ms` initial delay, `33 ms` interval) and
    /// returns any repeated [`DesktopOutcome`]s produced at `now_ms`.
    pub fn tick_key_repeat(&mut self, now_ms: u64) -> Vec<DesktopOutcome> {
        if now_ms > self.clock_ms {
            self.clock_ms = now_ms;
        }
        if self.trusted_prompt.is_active() || self.hung_app.is_active() {
            self.key_repeat.cancel();
            return Vec::new();
        }
        let Some(code) = self.key_repeat.poll_due(now_ms) else {
            return Vec::new();
        };
        let mut outcomes = Vec::new();
        let (first, second) =
            translate_key_seq(self.keymap, code, self.modifiers, &mut self.dead_key);
        if let Some(kind) = first {
            self.dispatch_translated_key(code, kind, &mut outcomes);
        }
        if let Some(kind) = second {
            self.dispatch_translated_key(code, kind, &mut outcomes);
        }
        outcomes
    }

    pub(super) fn handle_key_event(
        &mut self,
        code: u16,
        pressed: bool,
        outcomes: &mut Vec<DesktopOutcome>,
    ) {
        let was_meta = self.modifiers.meta;
        let was_alt = self.modifiers.alt;
        if self.mod_keys.apply(code, pressed, &mut self.modifiers) {
            if code == KEY_LEFTMETA || code == KEY_RIGHTMETA {
                if pressed && !was_meta {
                    self.super_tap_clean = true;
                } else if !pressed && !self.modifiers.meta && self.super_tap_clean {
                    self.super_tap_clean = false;
                    self.toggle_shell_overlay(ShellOverlayKind::MissionControl);
                }
            } else if pressed {
                self.super_tap_clean = false;
            }
            if was_alt && !self.modifiers.alt && self.alt_tab.take().is_some() {
                self.mark_full_dirty();
            }
            if self.modifiers.ctrl || self.modifiers.alt || self.modifiers.meta {
                self.key_repeat.cancel();
            }
            return;
        }
        if !pressed {
            self.key_repeat.release(code);
            return;
        }
        self.super_tap_clean = false;
        self.m92.max_hover_dwell = None;
        // Standard OS function-key shortcuts (handled directly on evdev keycode across all keymaps).
        if code == KEY_F4 && self.modifiers.alt && !self.modifiers.ctrl && !self.modifiers.meta {
            self.key_repeat.cancel();
            if let Some(win_id) = self.active_window_id() {
                self.request_user_close(win_id, outcomes);
            }
            return;
        }
        if code == KEY_F10 && self.modifiers.alt && !self.modifiers.ctrl && !self.modifiers.meta {
            self.key_repeat.cancel();
            if let Some(win_id) = self.active_window_id()
                && let Ok(bounds) = self.toggle_maximize_window(win_id)
            {
                self.emit_window_resize_outcomes(win_id, bounds, outcomes);
            }
            return;
        }
        if code == KEY_F11 && !self.modifiers.ctrl && !self.modifiers.alt && !self.modifiers.meta {
            self.key_repeat.cancel();
            if let Some(win_id) = self.active_window_id()
                && let Ok(bounds) = self.toggle_fullscreen_window(win_id)
            {
                self.emit_window_resize_outcomes(win_id, bounds, outcomes);
            }
            return;
        }
        let (first, second) =
            translate_key_seq(self.keymap, code, self.modifiers, &mut self.dead_key);
        let Some(first_kind) = first else {
            self.key_repeat.cancel();
            return;
        };
        let es_altgr = self.keymap == Keymap::Es
            && self.modifiers.ctrl
            && self.modifiers.alt
            && !self.modifiers.meta
            && is_es_altgr_code(code);
        let repeat_mods_ok =
            (!self.modifiers.ctrl && !self.modifiers.alt && !self.modifiers.meta) || es_altgr;
        if repeat_mods_ok && is_repeatable_key_kind(first_kind) {
            self.key_repeat.arm(code, self.clock_ms);
        } else {
            self.key_repeat.cancel();
        }
        self.dispatch_translated_key(code, first_kind, outcomes);
        if let Some(second_kind) = second {
            self.dispatch_translated_key(code, second_kind, outcomes);
        }
    }

    fn dispatch_translated_key(
        &mut self,
        code: u16,
        kind: KeyKind,
        outcomes: &mut Vec<DesktopOutcome>,
    ) {
        match kind {
            KeyKind::VolumeMute => {
                if self.volume_pct == 0 {
                    self.volume_pct = self.last_unmuted_volume.max(50);
                } else {
                    self.last_unmuted_volume = self.volume_pct;
                    self.volume_pct = 0;
                }
                self.show_osd(OsdKind::Volume {
                    pct: self.volume_pct,
                    muted: self.volume_pct == 0,
                });
                self.mark_shell_bars_dirty();
                outcomes.push(DesktopOutcome::LaunchRequested(String::from("vol_mute")));
                return;
            }
            KeyKind::VolumeDown => {
                self.volume_pct = self.volume_pct.saturating_sub(5);
                if self.volume_pct > 0 {
                    self.last_unmuted_volume = self.volume_pct;
                }
                self.show_osd(OsdKind::Volume {
                    pct: self.volume_pct,
                    muted: self.volume_pct == 0,
                });
                self.mark_shell_bars_dirty();
                outcomes.push(DesktopOutcome::LaunchRequested(String::from("vol_down")));
                return;
            }
            KeyKind::VolumeUp => {
                self.volume_pct = self.volume_pct.saturating_add(5).min(100);
                self.last_unmuted_volume = self.volume_pct;
                self.show_osd(OsdKind::Volume {
                    pct: self.volume_pct,
                    muted: false,
                });
                self.mark_shell_bars_dirty();
                outcomes.push(DesktopOutcome::LaunchRequested(String::from("vol_up")));
                return;
            }
            KeyKind::BrightnessDown => {
                let next = self.brightness_pct().saturating_sub(10).clamp(15, 100);
                self.set_brightness_pct(next);
                self.show_osd(OsdKind::Brightness { pct: next });
                outcomes.push(DesktopOutcome::LaunchRequested(String::from(
                    "brightness_down",
                )));
                return;
            }
            KeyKind::BrightnessUp => {
                let next = self.brightness_pct().saturating_add(10).clamp(15, 100);
                self.set_brightness_pct(next);
                self.show_osd(OsdKind::Brightness { pct: next });
                outcomes.push(DesktopOutcome::LaunchRequested(String::from(
                    "brightness_up",
                )));
                return;
            }
            _ => {}
        }
        if kind == KeyKind::Escape {
            if self.cancel_active_drag(outcomes) {
                return;
            }
            if let Some(menu) = self.context_menu.take() {
                self.hovered_context_item = None;
                self.mark_shadowed_dirty(menu.rect, crate::shadow::ShadowElevation::Floating);
                return;
            }
            if self.dismiss_window_menu() || self.dismiss_dock_menu() {
                return;
            }
            if self.dismiss_tray_popup() {
                return;
            }
            if let Some(switcher) = self.alt_tab.take() {
                if let Some(orig) = switcher.original
                    && self.activate_window(orig).is_ok()
                {
                    outcomes.push(DesktopOutcome::WindowActivated(orig));
                }
                self.mark_full_dirty();
                return;
            }
        }
        if !self.modifiers.meta && !self.modifiers.ctrl && !self.modifiers.alt {
            let handled = match self.m92.active_overlay {
                ShellOverlayKind::ControlCenter => self.handle_control_center_key(kind, outcomes),
                ShellOverlayKind::QuickAccessDrawer => self.handle_quick_drawer_key(kind, outcomes),
                _ => false,
            };
            if handled {
                return;
            }
        }
        if self.handle_m92_key(kind) {
            return;
        }
        if kind == KeyKind::PrintScreen
            || (matches!(kind, KeyKind::Char('s' | 'S'))
                && self.modifiers.ctrl
                && self.modifiers.shift
                && !self.modifiers.alt)
        {
            outcomes.push(DesktopOutcome::LaunchRequested(String::from("screenshot")));
            return;
        }
        if kind == KeyKind::Tab && self.modifiers.alt {
            self.dismiss_transient_overlays_for_switch();
            if let Some(next_id) = self.step_alt_tab(self.modifiers.shift) {
                outcomes.push(DesktopOutcome::WindowActivated(next_id));
            }
            return;
        }
        if matches!(kind, KeyKind::Char('l' | 'L')) && self.modifiers.ctrl && self.modifiers.alt {
            outcomes.push(DesktopOutcome::LaunchRequested(String::from("lock")));
            return;
        }
        if matches!(kind, KeyKind::Char('t' | 'T'))
            && self.modifiers.ctrl
            && self.modifiers.alt
            && !self.modifiers.meta
        {
            outcomes.push(DesktopOutcome::LaunchRequested(String::from("terminal")));
            return;
        }
        if kind == KeyKind::Char(' ')
            && (self.modifiers.alt || self.modifiers.meta)
            && !self.modifiers.ctrl
        {
            self.trigger_pinned_app(0, "launcher", true, outcomes);
            return;
        }
        if self.modifiers.meta && !self.modifiers.ctrl && !self.modifiers.alt {
            match kind {
                KeyKind::Char('l' | 'L') => {
                    outcomes.push(DesktopOutcome::LaunchRequested(String::from("lock")));
                    return;
                }
                KeyKind::Char('e' | 'E') => {
                    outcomes.push(DesktopOutcome::LaunchRequested(String::from("files")));
                    return;
                }
                KeyKind::Enter => {
                    outcomes.push(DesktopOutcome::LaunchRequested(String::from("terminal")));
                    return;
                }
                KeyKind::Char('i' | 'I') => {
                    outcomes.push(DesktopOutcome::LaunchRequested(String::from("settings")));
                    return;
                }
                KeyKind::Char('d' | 'D') => {
                    let minimized = self.toggle_show_desktop();
                    if !minimized && let Some(aid) = self.active_window_id() {
                        outcomes.push(DesktopOutcome::WindowActivated(aid));
                    }
                    return;
                }
                KeyKind::Char('m' | 'M') => {
                    if let Some(win_id) = self.active_window_id()
                        && let Ok(bounds) = self.toggle_maximize_window(win_id)
                    {
                        self.emit_window_resize_outcomes(win_id, bounds, outcomes);
                    }
                    return;
                }
                KeyKind::Char('h' | 'H') => {
                    if let Some(win_id) = self.active_window_id() {
                        let _ = self.minimize_window(win_id);
                    }
                    return;
                }
                _ => {}
            }
        }
        // Ctrl+Alt+1..4 (non-ES, preserving ISO-ES AltGr fallback |@#~) or Super+1..4 switches workspace.
        if (self.keymap != Keymap::Es
            && self.modifiers.ctrl
            && self.modifiers.alt
            && !self.modifiers.meta)
            || (self.modifiers.meta && !self.modifiers.ctrl && !self.modifiers.alt)
        {
            let target_ws = match code {
                crate::input::KEY_1 => Some(0u8),
                crate::input::KEY_2 => Some(1u8),
                crate::input::KEY_3 => Some(2u8),
                crate::input::KEY_4 => Some(3u8),
                _ => None,
            };
            if let Some(ws) = target_ws {
                if self.modifiers.shift
                    && let Some(active_id) = self.active_window_id()
                {
                    let _ = self.move_window_to_workspace(active_id, ws);
                }
                if self.switch_workspace(ws)
                    && let Some(active_id) = self.active_window_id()
                {
                    outcomes.push(DesktopOutcome::WindowActivated(active_id));
                }
                return;
            }
        }
        if self.modifiers.alt
            && !self.modifiers.meta
            && !self.modifiers.ctrl
            && !self.modifiers.shift
            && matches!(kind, KeyKind::Left | KeyKind::Right)
            && let Some(win_id) = self.active_window_id()
            && self.window_wants_alt_nav(win_id)
        {
            let node_id = self
                .window(win_id)
                .and_then(|w| w.tree.focused_node())
                .unwrap_or(0);
            let arg = if kind == KeyKind::Left {
                "alt+left"
            } else {
                "alt+right"
            };
            outcomes.push(DesktopOutcome::Action(ActionEvent {
                window_id: win_id,
                node_id,
                action: String::from("shortcut"),
                arg: String::from(arg),
            }));
            return;
        }
        if (self.modifiers.alt || self.modifiers.meta)
            && !self.modifiers.ctrl
            && let Some(snap) = match (self.modifiers.shift, kind) {
                (false, KeyKind::Left) => Some(WindowSnap::Left),
                (false, KeyKind::Right) => Some(WindowSnap::Right),
                (false, KeyKind::Up) => Some(WindowSnap::Maximize),
                (false, KeyKind::Down) => Some(WindowSnap::Restore),
                (true, KeyKind::Left) => Some(WindowSnap::TopLeft),
                (true, KeyKind::Right) => Some(WindowSnap::TopRight),
                (true, KeyKind::Up) => Some(WindowSnap::BottomLeft),
                (true, KeyKind::Down) => Some(WindowSnap::BottomRight),
                _ => None,
            }
        {
            if let Some(win_id) = self.active_window_id()
                && let Ok(new_bounds) = self.snap_window(win_id, snap)
            {
                self.emit_window_resize_outcomes(win_id, new_bounds, outcomes);
            }
            return;
        }
        let Some(win_id) = self.active_window_id() else {
            return;
        };
        let self_caret = self.focused_is_self_caret_input(win_id);
        match kind {
            KeyKind::Tab => {
                if self.modifiers.ctrl && !self.modifiers.alt && !self.modifiers.meta {
                    let node_id = self
                        .window(win_id)
                        .and_then(|w| w.tree.focused_node())
                        .unwrap_or(0);
                    outcomes.push(DesktopOutcome::Action(ActionEvent {
                        window_id: win_id,
                        node_id,
                        action: String::from("shortcut"),
                        arg: String::from(if self.modifiers.shift {
                            "ctrl+shift+tab"
                        } else {
                            "ctrl+tab"
                        }),
                    }));
                    return;
                }
                self.focus_visible = true;
                if self.focused_wants_tab(win_id) {
                    let node_id = self
                        .window(win_id)
                        .and_then(|w| w.tree.focused_node())
                        .unwrap_or(0);
                    outcomes.push(DesktopOutcome::Action(ActionEvent {
                        window_id: win_id,
                        node_id,
                        action: String::from("key"),
                        arg: String::from(if self.modifiers.shift {
                            "Shift+Tab"
                        } else {
                            "Tab"
                        }),
                    }));
                } else if let Ok(Some(focused_id)) = if self.modifiers.shift {
                    self.focus_prev(win_id)
                } else {
                    self.focus_next(win_id)
                } {
                    if self.a11y.screen_reader {
                        let _ = self.record_screen_reader_focus(win_id, focused_id);
                    }
                    if self.a11y.magnifier_pct > 100 {
                        self.mark_magnifier_dirty();
                    }
                    outcomes.push(DesktopOutcome::Action(ActionEvent {
                        window_id: win_id,
                        node_id: focused_id,
                        action: String::from("focus"),
                        arg: String::new(),
                    }));
                } else {
                    let node_id = self
                        .window(win_id)
                        .and_then(|w| w.tree.focused_node())
                        .unwrap_or(0);
                    outcomes.push(DesktopOutcome::Action(ActionEvent {
                        window_id: win_id,
                        node_id,
                        action: String::from("key"),
                        arg: String::from("Tab"),
                    }));
                }
            }
            KeyKind::Backspace => {
                if self_caret {
                    let node_id = self
                        .window(win_id)
                        .and_then(|w| w.tree.focused_node())
                        .unwrap_or(0);
                    outcomes.push(DesktopOutcome::Action(ActionEvent {
                        window_id: win_id,
                        node_id,
                        action: String::from("key"),
                        arg: format_key_combo(
                            self.modifiers.ctrl,
                            self.modifiers.shift,
                            "Backspace",
                        ),
                    }));
                } else if self.modifiers.ctrl && !self.focused_is_text_input(win_id) {
                    let node_id = self
                        .window(win_id)
                        .and_then(|w| w.tree.focused_node())
                        .unwrap_or(0);
                    outcomes.push(DesktopOutcome::Action(ActionEvent {
                        window_id: win_id,
                        node_id,
                        action: String::from("key"),
                        arg: format_key_combo(true, self.modifiers.shift, "Backspace"),
                    }));
                } else if let Some(ev) = self.edit_focused_text_input_caret(
                    win_id,
                    |v, caret, select_all| {
                        if *select_all {
                            v.clear();
                            *caret = 0;
                            *select_all = false;
                        } else if *caret > 0 {
                            let start = char_to_byte_idx(v, *caret - 1);
                            let end = char_to_byte_idx(v, *caret);
                            v.replace_range(start..end, "");
                            *caret -= 1;
                        }
                    },
                    "key",
                    String::from("Backspace"),
                ) {
                    outcomes.push(DesktopOutcome::Action(ev));
                }
            }
            KeyKind::Enter => {
                if let Some(ev) = self.activate_focused(win_id, "Enter", true) {
                    outcomes.push(DesktopOutcome::Action(ev));
                }
            }
            KeyKind::Char(' ')
                if !self.modifiers.ctrl
                    && !self.modifiers.alt
                    && self.focused_is_pressable(win_id) =>
            {
                if let Some(ev) = self.activate_focused(win_id, " ", false) {
                    outcomes.push(DesktopOutcome::Action(ev));
                }
            }
            KeyKind::Char(ch) if self.modifiers.ctrl && matches!(ch, 'c' | 'C') => {
                let focused = self
                    .window(win_id)
                    .and_then(|w| w.tree.focused_node())
                    .unwrap_or(0);
                let focused_node = self.window(win_id).and_then(|w| w.tree.get(focused));
                if focused_node.is_some_and(crate::a11y_boot::is_private_semantic_node) {
                    return;
                }
                if self.modifiers.shift && !self.modifiers.alt && !self.modifiers.altgr {
                    outcomes.push(DesktopOutcome::Action(ActionEvent {
                        window_id: win_id,
                        node_id: focused,
                        action: String::from("shortcut"),
                        arg: String::from("ctrl+shift+c"),
                    }));
                } else if self_caret {
                    outcomes.push(DesktopOutcome::Action(ActionEvent {
                        window_id: win_id,
                        node_id: focused,
                        action: String::from("clipboard_copy"),
                        arg: String::new(),
                    }));
                } else {
                    let copied = focused_node
                        .filter(|n| n.role == Role::TextInput)
                        .map(|n| n.value.clone());
                    if let Some(text) = copied {
                        self.set_clipboard(&text);
                    }
                    outcomes.push(DesktopOutcome::Action(ActionEvent {
                        window_id: win_id,
                        node_id: focused,
                        action: String::from("clipboard_copy"),
                        arg: self.clipboard.clone(),
                    }));
                }
            }
            KeyKind::Char(ch) if self.modifiers.ctrl && matches!(ch, 'v' | 'V') => {
                let focused = self
                    .window(win_id)
                    .and_then(|w| w.tree.focused_node())
                    .unwrap_or(0);
                if self.modifiers.shift
                    && !self.modifiers.alt
                    && !self.modifiers.altgr
                    && !self.focused_is_text_input(win_id)
                {
                    outcomes.push(DesktopOutcome::Action(ActionEvent {
                        window_id: win_id,
                        node_id: focused,
                        action: String::from("shortcut"),
                        arg: String::from("ctrl+shift+v"),
                    }));
                    return;
                }
                let clip_text = self.clipboard.clone();
                if self_caret {
                    outcomes.push(DesktopOutcome::Action(ActionEvent {
                        window_id: win_id,
                        node_id: focused,
                        action: String::from("paste"),
                        arg: clip_text,
                    }));
                } else {
                    let fallback = clip_text.clone();
                    if let Some(ev) = self.edit_focused_text_input_caret(
                        win_id,
                        |v, caret, select_all| {
                            if *select_all {
                                v.clear();
                                *caret = 0;
                                *select_all = false;
                            }
                            let byte_idx = char_to_byte_idx(v, *caret);
                            v.insert_str(byte_idx, &clip_text);
                            *caret += clip_text.chars().count();
                        },
                        "clipboard_paste",
                        fallback,
                    ) {
                        outcomes.push(DesktopOutcome::Action(ev));
                    }
                }
            }
            KeyKind::Char(ch) if self.modifiers.ctrl && matches!(ch, 'x' | 'X') => {
                let focused = self
                    .window(win_id)
                    .and_then(|w| w.tree.focused_node())
                    .unwrap_or(0);
                let is_private = self
                    .window(win_id)
                    .and_then(|w| w.tree.get(focused))
                    .is_some_and(crate::a11y_boot::is_private_semantic_node);
                if is_private {
                    return;
                }
                if self_caret {
                    outcomes.push(DesktopOutcome::Action(ActionEvent {
                        window_id: win_id,
                        node_id: focused,
                        action: String::from("clipboard_cut"),
                        arg: String::new(),
                    }));
                } else {
                    let mut cut_text: Option<String> = None;
                    let ev = self.edit_focused_text_input_caret(
                        win_id,
                        |v, caret, select_all| {
                            cut_text = Some(v.clone());
                            v.clear();
                            *caret = 0;
                            *select_all = false;
                        },
                        "clipboard_cut",
                        String::new(),
                    );
                    if let Some(text) = cut_text {
                        self.set_clipboard(&text);
                    }
                    if let Some(ev) = ev {
                        outcomes.push(DesktopOutcome::Action(ev));
                    }
                }
            }
            KeyKind::Char(ch)
                if self.modifiers.ctrl
                    && !self.modifiers.alt
                    && !self.modifiers.altgr
                    && matches!(
                        ch.to_ascii_lowercase(),
                        'a' | 's'
                            | 'f'
                            | 'w'
                            | 'r'
                            | 'n'
                            | 't'
                            | 'l'
                            | 'q'
                            | 'd'
                            | 'z'
                            | 'y'
                            | 'u'
                            | 'e'
                            | 'g'
                            | '+'
                            | '='
                            | '-'
                            | '_'
                            | '0'
                    ) =>
            {
                let focused = self
                    .window(win_id)
                    .and_then(|w| w.tree.focused_node())
                    .unwrap_or(0);
                let lower = ch.to_ascii_lowercase();
                if lower == 'a' && !self.modifiers.shift {
                    if self_caret {
                        outcomes.push(DesktopOutcome::Action(ActionEvent {
                            window_id: win_id,
                            node_id: focused,
                            action: String::from("select_all"),
                            arg: String::new(),
                        }));
                        return;
                    }
                    if let Some(len) = self
                        .window(win_id)
                        .and_then(|w| w.tree.get(focused))
                        .filter(|n| n.role == Role::TextInput)
                        .map(|n| n.value.chars().count())
                    {
                        self.text_caret = Some((win_id, focused, len));
                        self.text_select_all = true;
                        self.caret_blink_epoch_ms = self.clock_ms;
                        self.mark_node_dirty(win_id, focused);
                    }
                }
                let shortcut = match (self.modifiers.shift, lower) {
                    (true, 't') => "ctrl+shift+t",
                    (true, 'w') => "ctrl+shift+w",
                    (true, 'n') => "ctrl+shift+n",
                    (true, 'z') => "ctrl+shift+z",
                    (_, '+' | '=') => "ctrl++",
                    (_, '-' | '_') => "ctrl+-",
                    (_, '0') => "ctrl+0",
                    (_, 'a') => "ctrl+a",
                    (_, 's') => "ctrl+s",
                    (_, 'f') => "ctrl+f",
                    (_, 'w') => "ctrl+w",
                    (_, 'r') => "ctrl+r",
                    (_, 't') => "ctrl+t",
                    (_, 'l') => "ctrl+l",
                    (_, 'q') => "ctrl+q",
                    (_, 'd') => "ctrl+d",
                    (_, 'z') => "ctrl+z",
                    (_, 'y') => "ctrl+y",
                    (_, 'u') => "ctrl+u",
                    (_, 'e') => "ctrl+e",
                    (_, 'g') => "ctrl+g",
                    _ => "ctrl+n",
                };
                outcomes.push(DesktopOutcome::Action(ActionEvent {
                    window_id: win_id,
                    node_id: focused,
                    action: String::from("shortcut"),
                    arg: String::from(shortcut),
                }));
            }
            KeyKind::Char(ch) => {
                let es_altgr = self.keymap == Keymap::Es
                    && self.modifiers.ctrl
                    && self.modifiers.alt
                    && !self.modifiers.meta
                    && is_es_altgr_code(code);
                if (!self.modifiers.ctrl && !self.modifiers.alt && !self.modifiers.meta) || es_altgr
                {
                    if self_caret {
                        let node_id = self
                            .window(win_id)
                            .and_then(|w| w.tree.focused_node())
                            .unwrap_or(0);
                        let mut s = String::new();
                        s.push(ch);
                        outcomes.push(DesktopOutcome::Action(ActionEvent {
                            window_id: win_id,
                            node_id,
                            action: String::from("text"),
                            arg: s,
                        }));
                    } else {
                        let mut s = String::new();
                        s.push(ch);
                        if let Some(ev) = self.edit_focused_text_input_caret(
                            win_id,
                            |v, caret, select_all| {
                                if *select_all {
                                    v.clear();
                                    *caret = 0;
                                    *select_all = false;
                                }
                                let byte_idx = char_to_byte_idx(v, *caret);
                                v.insert(byte_idx, ch);
                                *caret += 1;
                            },
                            "key",
                            s,
                        ) {
                            outcomes.push(DesktopOutcome::Action(ev));
                        }
                    }
                }
            }
            KeyKind::Delete
                if !self_caret
                    && !self.modifiers.ctrl
                    && !self.modifiers.alt
                    && !self.modifiers.meta
                    && self.focused_is_text_input(win_id) =>
            {
                if let Some(ev) = self.edit_focused_text_input_caret(
                    win_id,
                    |v, caret, select_all| {
                        if *select_all {
                            v.clear();
                            *caret = 0;
                            *select_all = false;
                        } else {
                            let len = v.chars().count();
                            if *caret < len {
                                let start = char_to_byte_idx(v, *caret);
                                let end = char_to_byte_idx(v, *caret + 1);
                                v.replace_range(start..end, "");
                            }
                        }
                    },
                    "key",
                    String::from("Delete"),
                ) {
                    outcomes.push(DesktopOutcome::Action(ev));
                }
            }
            KeyKind::Left | KeyKind::Right | KeyKind::Home | KeyKind::End
                if !self_caret
                    && !self.modifiers.ctrl
                    && !self.modifiers.alt
                    && !self.modifiers.meta
                    && !self.modifiers.shift
                    && self.focused_is_text_input(win_id) =>
            {
                self.move_text_input_caret(win_id, kind);
            }
            KeyKind::Escape
            | KeyKind::Delete
            | KeyKind::Home
            | KeyKind::End
            | KeyKind::Up
            | KeyKind::Down
            | KeyKind::Left
            | KeyKind::Right
            | KeyKind::PageUp
            | KeyKind::PageDown
            | KeyKind::PrintScreen
            | KeyKind::VolumeMute
            | KeyKind::VolumeDown
            | KeyKind::VolumeUp
            | KeyKind::BrightnessDown
            | KeyKind::BrightnessUp
            | KeyKind::F1
            | KeyKind::F2
            | KeyKind::F3
            | KeyKind::F4
            | KeyKind::F5
            | KeyKind::F6
            | KeyKind::F7
            | KeyKind::F8
            | KeyKind::F9
            | KeyKind::F10
            | KeyKind::F11
            | KeyKind::F12 => {
                let base = match kind {
                    KeyKind::Escape => "Escape",
                    KeyKind::Delete => "Delete",
                    KeyKind::Home => "Home",
                    KeyKind::End => "End",
                    KeyKind::Up => "Up",
                    KeyKind::Down => "Down",
                    KeyKind::Left => "Left",
                    KeyKind::Right => "Right",
                    KeyKind::PageUp => "PageUp",
                    KeyKind::PageDown => "PageDown",
                    KeyKind::F1 => "F1",
                    KeyKind::F2 => "F2",
                    KeyKind::F3 => "F3",
                    KeyKind::F4 => "F4",
                    KeyKind::F5 => "F5",
                    KeyKind::F6 => "F6",
                    KeyKind::F7 => "F7",
                    KeyKind::F8 => "F8",
                    KeyKind::F9 => "F9",
                    KeyKind::F10 => "F10",
                    KeyKind::F11 => "F11",
                    KeyKind::F12 => "F12",
                    _ => "",
                };
                if base.is_empty() {
                    return;
                }
                let allow_mods = matches!(
                    kind,
                    KeyKind::Delete
                        | KeyKind::Home
                        | KeyKind::End
                        | KeyKind::Up
                        | KeyKind::Down
                        | KeyKind::Left
                        | KeyKind::Right
                        | KeyKind::PageUp
                        | KeyKind::PageDown
                );
                let arg = if allow_mods {
                    format_key_combo(self.modifiers.ctrl, self.modifiers.shift, base)
                } else {
                    String::from(base)
                };
                let node_id = self
                    .window(win_id)
                    .and_then(|w| w.tree.focused_node())
                    .unwrap_or(0);
                outcomes.push(DesktopOutcome::Action(ActionEvent {
                    window_id: win_id,
                    node_id,
                    action: String::from("key"),
                    arg,
                }));
            }
        }
    }

    /// True when the focused node reacts to a press, as opposed to consuming text or raw keys.
    fn focused_is_pressable(&self, win_id: WindowId) -> bool {
        self.window(win_id)
            .and_then(|w| w.tree.focused_node().and_then(|id| w.tree.get(id)))
            .is_some_and(SemanticNode::is_pressable)
    }

    /// Builds the event for activating the focused node from the keyboard: pressable nodes
    /// click, text inputs submit (`Enter` only), anything else receives the raw key.
    fn activate_focused(&self, win_id: WindowId, key: &str, submit: bool) -> Option<ActionEvent> {
        let win = self.window(win_id)?;
        let node = win.tree.focused_node().and_then(|id| win.tree.get(id));
        let (action, arg) = match node {
            Some(n) if n.is_pressable() => ("click", String::new()),
            Some(n) if submit && n.role == Role::TextInput => ("submit", n.value.clone()),
            _ => ("key", String::from(key)),
        };
        Some(ActionEvent {
            window_id: win_id,
            node_id: node.map_or(0, |n| n.id),
            action: String::from(action),
            arg,
        })
    }

    /// True when the focused node is an enabled `Role::TextInput`.
    fn focused_is_text_input(&self, win_id: WindowId) -> bool {
        self.window(win_id)
            .and_then(|w| w.tree.focused_node().and_then(|id| w.tree.get(id)))
            .is_some_and(|n| n.role == Role::TextInput && !n.is_disabled())
    }

    /// True when the focused `Role::TextInput` owns its caret/selection/redaction
    /// (`ui_kit::TextFieldState`, declaring `"self_caret"` or `"password"` + `"text"`).
    fn focused_is_self_caret_input(&self, win_id: WindowId) -> bool {
        self.window(win_id)
            .and_then(|w| w.tree.focused_node().and_then(|id| w.tree.get(id)))
            .is_some_and(|n| {
                n.role == Role::TextInput
                    && !n.is_disabled()
                    && (n.actions.iter().any(|a| a == "self_caret")
                        || (n.actions.iter().any(|a| a == "password")
                            && n.actions.iter().any(|a| a == "text")))
            })
    }

    /// True when the focused node captures `Tab` instead of cycling semantic focus.
    fn focused_wants_tab(&self, win_id: WindowId) -> bool {
        self.window(win_id)
            .and_then(|w| w.tree.focused_node().and_then(|id| w.tree.get(id)))
            .is_some_and(|n| {
                !n.is_disabled()
                    && (n.actions.iter().any(|a| a == "tab_capture")
                        || (n.role == Role::Document && n.actions.iter().any(|a| a == "key")))
            })
    }

    /// True when `win_id` is a client window expecting `Alt+Left`/`Alt+Right` navigation
    /// rather than legacy `Alt+Arrow` window snapping (`Super+Arrows` always snaps).
    fn window_wants_alt_nav(&self, win_id: WindowId) -> bool {
        self.window(win_id).is_some_and(|w| {
            w.tree.nodes.len() > 1
                || w.tree
                    .nodes
                    .iter()
                    .any(|n| n.actions.iter().any(|a| a == "alt_nav" || a == "shortcut"))
        })
    }

    /// Resets `self.text_caret` to the end of `node_id` if it is a `Role::TextInput`, or clears it.
    pub(super) fn sync_caret_to_end(&mut self, win_id: WindowId, node_id: crate::semantic::NodeId) {
        let len = self
            .window(win_id)
            .and_then(|w| w.tree.get(node_id))
            .filter(|n| n.role == Role::TextInput && !n.is_disabled())
            .map(|n| n.value.chars().count());
        if let Some(end) = len {
            self.text_caret = Some((win_id, node_id, end));
            self.text_select_all = false;
            self.caret_blink_epoch_ms = self.clock_ms;
        } else {
            self.text_caret = None;
            self.text_select_all = false;
        }
    }

    fn move_text_input_caret(&mut self, win_id: WindowId, kind: KeyKind) {
        let Some((node_id, len)) = self.window(win_id).and_then(|w| {
            let fid = w.tree.focused_node()?;
            w.tree
                .get(fid)
                .filter(|n| n.role == Role::TextInput && !n.is_disabled())
                .map(|n| (fid, n.value.chars().count()))
        }) else {
            return;
        };
        let cur = match self.text_caret {
            Some((cw, cn, pos)) if cw == win_id && cn == node_id => pos.min(len),
            _ => len,
        };
        let next = match kind {
            KeyKind::Left => {
                if self.text_select_all {
                    0
                } else {
                    cur.saturating_sub(1)
                }
            }
            KeyKind::Right => {
                if self.text_select_all {
                    len
                } else {
                    cur.saturating_add(1).min(len)
                }
            }
            KeyKind::Home => 0,
            KeyKind::End => len,
            _ => cur,
        };
        self.text_caret = Some((win_id, node_id, next));
        self.text_select_all = false;
        self.caret_blink_epoch_ms = self.clock_ms;
        self.mark_node_dirty(win_id, node_id);
    }

    fn edit_focused_text_input_caret<F: FnOnce(&mut String, &mut usize, &mut bool)>(
        &mut self,
        win_id: WindowId,
        mutate: F,
        fallback_action: &'static str,
        fallback_arg: String,
    ) -> Option<ActionEvent> {
        let mut dirty_node = None;
        let mut dirty_bounds = None;
        let mut next_caret = self.text_caret;
        let mut select_all = self.text_select_all;
        let ev = if let Some(win) = self.windows.iter_mut().find(|w| w.id == win_id) {
            let focused = win.tree.focused_node();
            if let Some(node_id) = focused
                && let Some(node) = win.tree.get_mut(node_id)
                && node.role == Role::TextInput
                && !node.is_disabled()
            {
                let cur_len = node.value.chars().count();
                let mut caret = match next_caret {
                    Some((cw, cn, pos)) if cw == win_id && cn == node_id => pos.min(cur_len),
                    _ => {
                        select_all = false;
                        cur_len
                    }
                };
                mutate(&mut node.value, &mut caret, &mut select_all);
                let new_len = node.value.chars().count();
                next_caret = Some((win_id, node_id, caret.min(new_len)));
                let new_val = node.value.clone();
                dirty_node = Some((win_id, node_id));
                dirty_bounds = Some(win.bounds);
                Some(ActionEvent {
                    window_id: win_id,
                    node_id,
                    action: String::from("set_value"),
                    arg: new_val,
                })
            } else {
                Some(ActionEvent {
                    window_id: win_id,
                    node_id: focused.unwrap_or(0),
                    action: String::from(fallback_action),
                    arg: fallback_arg,
                })
            }
        } else {
            None
        };
        if let Some((dw, dn)) = dirty_node {
            self.text_caret = next_caret;
            self.text_select_all = select_all;
            self.caret_blink_epoch_ms = self.clock_ms;
            if let Some(bounds) = self.node_desktop_bounds(dw, dn).or(dirty_bounds) {
                self.mark_clamped_dirty(bounds);
            }
        }
        ev
    }
}

fn char_to_byte_idx(s: &str, char_idx: usize) -> usize {
    s.char_indices()
        .nth(char_idx)
        .map_or(s.len(), |(byte_idx, _)| byte_idx)
}

fn format_key_combo(ctrl: bool, shift: bool, base: &str) -> String {
    match (ctrl, shift) {
        (true, true) => format!("Ctrl+Shift+{base}"),
        (true, false) => format!("Ctrl+{base}"),
        (false, true) => format!("Shift+{base}"),
        (false, false) => String::from(base),
    }
}
