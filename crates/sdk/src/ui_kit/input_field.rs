// SPDX-License-Identifier: Apache-2.0
//! Universal `#![no_std]` `#![forbid(unsafe_code)]` single-line text input state machine with
//! UTF-8 safe caret movement, word jumping, mouse click/double-click/triple-click/drag selection,
//! clipboard copy/cut/paste, password bullet masking, horizontal scrolling, and crisp v6 rendering.

use alloc::string::String;
use alloc::vec::Vec;

use super::layout::UiRect;
use super::scene::{FAMILY_SANS, SceneBuilder, WEIGHT_REGULAR, center_text_y};
use super::text_metrics::{char_index_at_x, prefix_width, text_width};
use super::themes::{RADIUS_MD, TYPE_BODY};
use super::tokens::{ThemePalette, icon};

/// Result returned by [`TextFieldState::handle_action`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextFieldOutcome {
    Ignored,
    Changed,
    Submitted,
    FocusChanged(bool),
}

impl TextFieldOutcome {
    pub const fn is_handled(self) -> bool {
        !matches!(self, Self::Ignored)
    }

    pub const fn needs_redraw(self) -> bool {
        !matches!(self, Self::Ignored)
    }
}

/// Complete single-line text input state for search bars, forms, URL omniboxes, and passwords.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextFieldState {
    pub text: String,
    /// Caret position as a Unicode scalar value (`char`) index in `0..=text.chars().count()`.
    pub caret: usize,
    /// Selection anchor as a `char` index (`Some(a)` with `a != caret` denotes an active range).
    pub anchor: Option<usize>,
    /// Horizontal viewport scroll offset in logical pixels.
    pub scroll_x: u64,
    pub focused: bool,
    pub password: bool,
    pub reveal_password: bool,
    pub placeholder: String,
    /// Maximum allowed length in Unicode scalar values (`chars`).
    pub max_len: usize,
    last_text_x: u64,
}

impl Default for TextFieldState {
    fn default() -> Self {
        Self {
            text: String::new(),
            caret: 0,
            anchor: None,
            scroll_x: 0,
            focused: false,
            password: false,
            reveal_password: false,
            placeholder: String::new(),
            max_len: 1024,
            last_text_x: 0,
        }
    }
}

impl TextFieldState {
    /// Creates an empty text field with `placeholder`.
    pub fn new(placeholder: &str) -> Self {
        Self {
            placeholder: String::from(placeholder),
            ..Self::default()
        }
    }

    /// Creates a pre-populated text field with caret positioned at the end of `text`.
    pub fn with_text(text: &str, placeholder: &str) -> Self {
        let mut s = Self::new(placeholder);
        s.set_text(text);
        s
    }

    /// Creates a masked password text field (renders real `'•'` bullets, blocks hidden copy/cut).
    pub fn password(placeholder: &str) -> Self {
        Self {
            password: true,
            placeholder: String::from(placeholder),
            ..Self::default()
        }
    }

    /// Replaces the entire field text (sanitizing control characters and respecting `max_len`),
    /// placing the caret at the end and clearing any selection.
    pub fn set_text(&mut self, s: &str) {
        self.text.clear();
        for ch in s.chars().filter(|&c| !matches!(c, '\r' | '\n' | '\0')) {
            if self.text.chars().count() >= self.max_len {
                break;
            }
            self.text.push(ch);
        }
        self.caret = self.char_len();
        self.anchor = None;
        self.scroll_x = 0;
    }

    /// Returns the number of Unicode scalar values (`char`s) currently in `self.text`.
    pub fn char_len(&self) -> usize {
        self.text.chars().count()
    }

    /// Returns `Some((start_char, end_char))` when a non-empty selection exists.
    pub fn selection_range(&self) -> Option<(usize, usize)> {
        let len = self.char_len();
        let caret = self.caret.min(len);
        let anchor = self.anchor?.min(len);
        if anchor == caret {
            None
        } else if anchor < caret {
            Some((anchor, caret))
        } else {
            Some((caret, anchor))
        }
    }

    /// Returns the currently selected substring (or `""` if nothing is selected).
    pub fn selected_text(&self) -> &str {
        let Some((lo, hi)) = self.selection_range() else {
            return "";
        };
        let b0 = char_to_byte(&self.text, lo);
        let b1 = char_to_byte(&self.text, hi);
        &self.text[b0..b1]
    }

    /// Deletes the active selection if present, collapses the caret to its start, and returns
    /// `true` if any text was removed.
    pub fn delete_selection(&mut self) -> bool {
        let Some((lo, hi)) = self.selection_range() else {
            self.anchor = None;
            return false;
        };
        let b0 = char_to_byte(&self.text, lo);
        let b1 = char_to_byte(&self.text, hi);
        self.text.replace_range(b0..b1, "");
        self.caret = lo;
        self.anchor = None;
        true
    }

    /// Inserts `s` at the caret (replacing any active selection), stripping CR/LF/NUL and
    /// enforcing `self.max_len`.
    pub fn insert_str(&mut self, s: &str) {
        self.clamp_indices();
        self.delete_selection();
        let cur_chars = self.char_len();
        let avail = self.max_len.saturating_sub(cur_chars);
        if avail == 0 {
            return;
        }
        let mut clean = String::new();
        let mut added = 0usize;
        for ch in s.chars() {
            if matches!(ch, '\r' | '\n' | '\0') {
                continue;
            }
            if added >= avail {
                break;
            }
            clean.push(ch);
            added += 1;
        }
        if added == 0 {
            return;
        }
        let byte_idx = char_to_byte(&self.text, self.caret);
        self.text.insert_str(byte_idx, &clean);
        self.caret += added;
        self.anchor = None;
    }

    /// Deletes the active selection or the character immediately preceding the caret.
    pub fn backspace(&mut self) -> bool {
        self.clamp_indices();
        if self.delete_selection() {
            return true;
        }
        if self.caret == 0 {
            return false;
        }
        let b0 = char_to_byte(&self.text, self.caret - 1);
        let b1 = char_to_byte(&self.text, self.caret);
        self.text.replace_range(b0..b1, "");
        self.caret -= 1;
        true
    }

    /// Deletes the active selection or the character immediately after the caret.
    pub fn delete(&mut self) -> bool {
        self.clamp_indices();
        if self.delete_selection() {
            return true;
        }
        let len = self.char_len();
        if self.caret >= len {
            return false;
        }
        let b0 = char_to_byte(&self.text, self.caret);
        let b1 = char_to_byte(&self.text, self.caret + 1);
        self.text.replace_range(b0..b1, "");
        true
    }

    /// Deletes the active selection or the word immediately preceding the caret (`Ctrl+Backspace`).
    pub fn delete_word_back(&mut self) -> bool {
        self.clamp_indices();
        if self.delete_selection() {
            return true;
        }
        if self.caret == 0 {
            return false;
        }
        let target = word_left_pos(&self.text, self.caret);
        if target == self.caret {
            return false;
        }
        let b0 = char_to_byte(&self.text, target);
        let b1 = char_to_byte(&self.text, self.caret);
        self.text.replace_range(b0..b1, "");
        self.caret = target;
        true
    }

    /// Deletes the active selection or the word immediately after the caret (`Ctrl+Delete`).
    pub fn delete_word_forward(&mut self) -> bool {
        self.clamp_indices();
        if self.delete_selection() {
            return true;
        }
        let target = word_right_pos(&self.text, self.caret);
        if target == self.caret {
            return false;
        }
        let b0 = char_to_byte(&self.text, self.caret);
        let b1 = char_to_byte(&self.text, target);
        self.text.replace_range(b0..b1, "");
        true
    }

    /// Moves the caret one character left (or collapses selection to its left edge when `!shift`).
    pub fn move_left(&mut self, shift: bool) {
        self.clamp_indices();
        if !shift && let Some((lo, _)) = self.selection_range() {
            self.caret = lo;
            self.anchor = None;
            return;
        }
        let next = self.caret.saturating_sub(1);
        self.move_caret_to(next, shift);
    }

    /// Moves the caret one character right (or collapses selection to its right edge when `!shift`).
    pub fn move_right(&mut self, shift: bool) {
        self.clamp_indices();
        if !shift && let Some((_, hi)) = self.selection_range() {
            self.caret = hi;
            self.anchor = None;
            return;
        }
        let next = (self.caret + 1).min(self.char_len());
        self.move_caret_to(next, shift);
    }

    /// Moves the caret left to the previous word boundary (`Ctrl+Left` / `Ctrl+Shift+Left`).
    pub fn move_word_left(&mut self, shift: bool) {
        self.clamp_indices();
        let next = word_left_pos(&self.text, self.caret);
        self.move_caret_to(next, shift);
    }

    /// Moves the caret right to the next word boundary (`Ctrl+Right` / `Ctrl+Shift+Right`).
    pub fn move_word_right(&mut self, shift: bool) {
        self.clamp_indices();
        let next = word_right_pos(&self.text, self.caret);
        self.move_caret_to(next, shift);
    }

    /// Moves the caret to the start of the text (`Home` / `Shift+Home`).
    pub fn move_home(&mut self, shift: bool) {
        self.clamp_indices();
        self.move_caret_to(0, shift);
    }

    /// Moves the caret to the end of the text (`End` / `Shift+End`).
    pub fn move_end(&mut self, shift: bool) {
        self.clamp_indices();
        let end = self.char_len();
        self.move_caret_to(end, shift);
    }

    /// Selects the entire field contents (`Ctrl+A` / triple-click).
    pub fn select_all(&mut self) {
        let len = self.char_len();
        if len == 0 {
            self.caret = 0;
            self.anchor = None;
        } else {
            self.anchor = Some(0);
            self.caret = len;
        }
    }

    /// Returns a copy of the selected text, refusing hidden password fields (`password && !reveal_password`).
    pub fn copy_text(&self) -> Option<String> {
        if self.password && !self.reveal_password {
            return None;
        }
        let sel = self.selected_text();
        if sel.is_empty() {
            None
        } else {
            Some(String::from(sel))
        }
    }

    /// Cuts the selected text, returning it while deleting it from the field. Refuses hidden password fields.
    pub fn cut_text(&mut self) -> Option<String> {
        let copied = self.copy_text()?;
        self.delete_selection();
        Some(copied)
    }

    /// Pastes `clip` at the current caret, replacing any active selection.
    pub fn paste_text(&mut self, clip: &str) {
        self.insert_str(clip);
    }

    /// Returns the rendered string (`'•'` bullets when masked, plaintext otherwise).
    pub fn display_text(&self) -> String {
        if self.password && !self.reveal_password {
            let count = self.char_len();
            let mut masked = String::with_capacity(count * 3);
            for _ in 0..count {
                masked.push('\u{2022}');
            }
            masked
        } else {
            self.text.clone()
        }
    }

    /// Positions the caret via a mouse click at pixel offset `rel_x` relative to the text viewport left.
    pub fn click_at(&mut self, rel_x: u64, px: u16, weight: u64, shift: bool) {
        self.clamp_indices();
        self.focused = true;
        let visual = self.display_text();
        let target = rel_x.saturating_add(self.scroll_x);
        let idx = char_index_at_x(&visual, target, px, weight);
        self.move_caret_to(idx, shift);
    }

    /// Selects the word (or entire masked password) under pixel offset `rel_x`.
    pub fn double_click_at(&mut self, rel_x: u64, px: u16, weight: u64) {
        self.clamp_indices();
        self.focused = true;
        if self.password && !self.reveal_password {
            self.select_all();
            return;
        }
        let target = rel_x.saturating_add(self.scroll_x);
        let idx = char_index_at_x(&self.text, target, px, weight);
        let (lo, hi) = word_bounds_at(&self.text, idx);
        if lo == hi {
            self.anchor = None;
            self.caret = lo;
        } else {
            self.anchor = Some(lo);
            self.caret = hi;
        }
    }

    /// Triple-click selects the entire input line.
    pub fn triple_click(&mut self) {
        self.focused = true;
        self.select_all();
    }

    /// Extends selection to pixel offset `rel_x` while preserving the existing anchor.
    pub fn drag_to(&mut self, rel_x: u64, px: u16, weight: u64) {
        self.clamp_indices();
        self.focused = true;
        let visual = self.display_text();
        let target = rel_x.saturating_add(self.scroll_x);
        let idx = char_index_at_x(&visual, target, px, weight);
        if self.anchor.is_none() {
            self.anchor = Some(self.caret);
        }
        self.caret = idx;
        if self.anchor == Some(self.caret) {
            self.anchor = None;
        }
    }

    /// Dispatches a compositor UI event (`"text"`, `"key"`, `"key_down"`, `"click"`,
    /// `"double_click"`, `"triple_click"`, `"drag"`, `"paste"`, `"clipboard_paste"`, `"copy"`,
    /// `"clipboard_copy"`, `"cut"`, `"clipboard_cut"`, `"select_all"`, `"shortcut"`,
    /// `"set_value"`, `"submit"`, `"focus"`, `"blur"`, `"focus_changed"`).
    pub fn handle_action<G, S>(
        &mut self,
        action: &str,
        arg: &str,
        mut clipboard_get: G,
        mut clipboard_set: S,
    ) -> TextFieldOutcome
    where
        G: FnMut() -> Option<String>,
        S: FnMut(&str),
    {
        match action {
            "focus" => {
                self.focused = true;
                TextFieldOutcome::FocusChanged(true)
            }
            "blur" => {
                self.focused = false;
                self.anchor = None;
                TextFieldOutcome::FocusChanged(false)
            }
            "focus_changed" => {
                let gained = !matches!(arg.trim(), "0" | "false" | "FALSE" | "");
                self.focused = gained;
                if !gained {
                    self.anchor = None;
                }
                TextFieldOutcome::FocusChanged(gained)
            }
            "submit" => TextFieldOutcome::Submitted,
            "set_value" => {
                self.set_text(arg);
                TextFieldOutcome::Changed
            }
            "text" => {
                if arg.is_empty() {
                    return TextFieldOutcome::Ignored;
                }
                self.insert_str(arg);
                TextFieldOutcome::Changed
            }
            "select_all" => {
                self.select_all();
                TextFieldOutcome::Changed
            }
            "paste" | "clipboard_paste" => {
                if !arg.is_empty() {
                    self.paste_text(arg);
                    TextFieldOutcome::Changed
                } else if let Some(clip) = clipboard_get()
                    && !clip.is_empty()
                {
                    self.paste_text(&clip);
                    TextFieldOutcome::Changed
                } else {
                    TextFieldOutcome::Ignored
                }
            }
            "copy" | "clipboard_copy" => {
                if let Some(sel) = self.copy_text() {
                    clipboard_set(&sel);
                    TextFieldOutcome::Changed
                } else {
                    TextFieldOutcome::Ignored
                }
            }
            "cut" | "clipboard_cut" => {
                if let Some(sel) = self.cut_text() {
                    clipboard_set(&sel);
                    TextFieldOutcome::Changed
                } else {
                    TextFieldOutcome::Ignored
                }
            }
            "shortcut" => self.handle_key_combo(arg, &mut clipboard_get, &mut clipboard_set),
            "key" | "key_down" => {
                self.handle_key_combo(arg, &mut clipboard_get, &mut clipboard_set)
            }
            "click" => {
                if let Some((raw_x, shift)) = parse_pointer_x(arg) {
                    let rel_x = raw_x.saturating_sub(self.last_text_x);
                    self.click_at(rel_x, TYPE_BODY, WEIGHT_REGULAR, shift);
                    TextFieldOutcome::Changed
                } else {
                    let was = self.focused;
                    self.focused = true;
                    if !was {
                        self.caret = self.char_len();
                        self.anchor = None;
                        TextFieldOutcome::FocusChanged(true)
                    } else {
                        TextFieldOutcome::Changed
                    }
                }
            }
            "double_click" => {
                if let Some((raw_x, _)) = parse_pointer_x(arg) {
                    let rel_x = raw_x.saturating_sub(self.last_text_x);
                    self.double_click_at(rel_x, TYPE_BODY, WEIGHT_REGULAR);
                } else {
                    self.select_all();
                }
                TextFieldOutcome::Changed
            }
            "triple_click" => {
                self.triple_click();
                TextFieldOutcome::Changed
            }
            "drag" => {
                if let Some((raw_x, _)) = parse_pointer_x(arg) {
                    let rel_x = raw_x.saturating_sub(self.last_text_x);
                    self.drag_to(rel_x, TYPE_BODY, WEIGHT_REGULAR);
                    TextFieldOutcome::Changed
                } else {
                    TextFieldOutcome::Ignored
                }
            }
            _ => TextFieldOutcome::Ignored,
        }
    }

    fn handle_key_combo<G, S>(
        &mut self,
        raw: &str,
        clipboard_get: &mut G,
        clipboard_set: &mut S,
    ) -> TextFieldOutcome
    where
        G: FnMut() -> Option<String>,
        S: FnMut(&str),
    {
        if raw.is_empty() {
            return TextFieldOutcome::Ignored;
        }
        // Single printable character shortcut (also covers `"+"` without misparsing as modifier).
        if raw.chars().count() == 1 {
            let ch = raw.chars().next().unwrap();
            if ch == '\r' || ch == '\n' {
                return TextFieldOutcome::Submitted;
            }
            if !ch.is_control() {
                self.insert_str(raw);
                return TextFieldOutcome::Changed;
            }
            return TextFieldOutcome::Ignored;
        }

        let mut ctrl = false;
        let mut shift = false;
        let mut alt = false;
        let mut key = raw;
        while let Some((prefix, rest)) = key.split_once('+') {
            if rest.is_empty() {
                break;
            }
            if prefix.eq_ignore_ascii_case("ctrl") || prefix.eq_ignore_ascii_case("control") {
                ctrl = true;
                key = rest;
            } else if prefix.eq_ignore_ascii_case("shift") {
                shift = true;
                key = rest;
            } else if prefix.eq_ignore_ascii_case("alt") {
                alt = true;
                key = rest;
            } else {
                break;
            }
        }
        if alt {
            return TextFieldOutcome::Ignored;
        }

        if key.eq_ignore_ascii_case("enter") || key.eq_ignore_ascii_case("return") {
            return TextFieldOutcome::Submitted;
        }
        if key.eq_ignore_ascii_case("backspace") {
            let changed = if ctrl {
                self.delete_word_back()
            } else {
                self.backspace()
            };
            return if changed {
                TextFieldOutcome::Changed
            } else {
                TextFieldOutcome::Ignored
            };
        }
        if key.eq_ignore_ascii_case("delete") || key.eq_ignore_ascii_case("del") {
            let changed = if ctrl {
                self.delete_word_forward()
            } else {
                self.delete()
            };
            return if changed {
                TextFieldOutcome::Changed
            } else {
                TextFieldOutcome::Ignored
            };
        }
        if key.eq_ignore_ascii_case("left") || key.eq_ignore_ascii_case("arrowleft") {
            if ctrl {
                self.move_word_left(shift);
            } else {
                self.move_left(shift);
            }
            return TextFieldOutcome::Changed;
        }
        if key.eq_ignore_ascii_case("right") || key.eq_ignore_ascii_case("arrowright") {
            if ctrl {
                self.move_word_right(shift);
            } else {
                self.move_right(shift);
            }
            return TextFieldOutcome::Changed;
        }
        if key.eq_ignore_ascii_case("home") {
            self.move_home(shift);
            return TextFieldOutcome::Changed;
        }
        if key.eq_ignore_ascii_case("end") {
            self.move_end(shift);
            return TextFieldOutcome::Changed;
        }
        if ctrl {
            if key.eq_ignore_ascii_case("a") {
                self.select_all();
                return TextFieldOutcome::Changed;
            }
            if key.eq_ignore_ascii_case("c") {
                if let Some(sel) = self.copy_text() {
                    clipboard_set(&sel);
                    return TextFieldOutcome::Changed;
                }
                return TextFieldOutcome::Ignored;
            }
            if key.eq_ignore_ascii_case("x") {
                if let Some(sel) = self.cut_text() {
                    clipboard_set(&sel);
                    return TextFieldOutcome::Changed;
                }
                return TextFieldOutcome::Ignored;
            }
            if key.eq_ignore_ascii_case("v") {
                if let Some(clip) = clipboard_get()
                    && !clip.is_empty()
                {
                    self.paste_text(&clip);
                    return TextFieldOutcome::Changed;
                }
                return TextFieldOutcome::Ignored;
            }
        }
        TextFieldOutcome::Ignored
    }

    /// Renders the text input into `sb` inside `rect` with `push_clip`/`pop_clip`, automatic
    /// caret-following horizontal scroll, selection highlight pill, crisp `2dp` vertical caret
    /// bar (never fake `'|'`), and real `'•'` password bullets.
    #[allow(clippy::too_many_arguments)]
    pub fn render(
        &mut self,
        sb: &mut SceneBuilder,
        node_id: u64,
        name: &str,
        rect: UiRect,
        pal: &ThemePalette,
        is_search: bool,
    ) {
        self.render_with_reveal_toggle(sb, node_id, None, name, rect, pal, is_search);
    }

    /// Renders the text input with an optional trailing `Eye`/`EyeOff` password reveal toggle button.
    #[allow(clippy::too_many_arguments)]
    pub fn render_with_reveal_toggle(
        &mut self,
        sb: &mut SceneBuilder,
        node_id: u64,
        toggle_node_id: Option<u64>,
        name: &str,
        rect: UiRect,
        pal: &ThemePalette,
        is_search: bool,
    ) {
        self.clamp_indices();
        let radius = if is_search {
            (rect.h / 2).min(18) as u16
        } else {
            RADIUS_MD
        };
        sb.rounded_rect(rect.x, rect.y, rect.w, rect.h, radius, pal.bg_input);
        let (border_color, border_thick) = if self.focused {
            (pal.accent, 2)
        } else {
            (pal.border_subtle, 1)
        };
        sb.rounded_border(
            rect.x,
            rect.y,
            rect.w,
            rect.h,
            radius,
            border_thick,
            border_color,
        );

        let pad_left: u64 = if is_search {
            let icon_sz: u16 = 14;
            let iy = rect.y + rect.h.saturating_sub(u64::from(icon_sz)) / 2;
            sb.icon(rect.x + 12, iy, icon_sz, icon::SEARCH, pal.text_muted);
            34
        } else {
            12
        };

        let show_toggle = self.password && toggle_node_id.is_some();
        let pad_right: u64 = if show_toggle { 36 } else { 12 };

        let text_x = rect.x.saturating_add(pad_left);
        let inner_w = rect.w.saturating_sub(pad_left.saturating_add(pad_right));
        self.last_text_x = text_x;

        let px = TYPE_BODY;
        let visual = self.display_text();
        let caret_px = prefix_width(&visual, self.caret, px, WEIGHT_REGULAR, FAMILY_SANS);
        let total_w = text_width(&visual, px, WEIGHT_REGULAR);

        if total_w <= inner_w {
            self.scroll_x = 0;
        } else {
            if caret_px < self.scroll_x {
                self.scroll_x = caret_px;
            } else if inner_w > 4 && caret_px > self.scroll_x.saturating_add(inner_w - 4) {
                self.scroll_x = caret_px.saturating_sub(inner_w - 4);
            }
            let max_scroll = total_w.saturating_sub(inner_w.saturating_sub(4));
            if self.scroll_x > max_scroll {
                self.scroll_x = max_scroll;
            }
        }

        if inner_w > 0 && rect.h > 2 {
            sb.push_clip(text_x, rect.y + 1, inner_w, rect.h.saturating_sub(2), 0);

            // Selection highlight pill behind text.
            if self.focused
                && let Some((lo, hi)) = self.selection_range()
            {
                let sel_x0 = prefix_width(&visual, lo, px, WEIGHT_REGULAR, FAMILY_SANS);
                let sel_x1 = prefix_width(&visual, hi, px, WEIGHT_REGULAR, FAMILY_SANS);
                if sel_x1 > self.scroll_x {
                    let vis_l = sel_x0.saturating_sub(self.scroll_x).min(inner_w);
                    let vis_r = sel_x1.saturating_sub(self.scroll_x).min(inner_w);
                    if vis_r > vis_l {
                        let sel_h = (u64::from(px) + 6).min(rect.h.saturating_sub(6));
                        let sel_y = rect.y + rect.h.saturating_sub(sel_h) / 2;
                        sb.rounded_rect(
                            text_x.saturating_add(vis_l),
                            sel_y,
                            vis_r - vis_l,
                            sel_h,
                            3,
                            pal.accent_soft,
                        );
                    }
                }
            }

            let ty = center_text_y(rect.y, rect.h, px);
            if self.text.is_empty() {
                if !self.placeholder.is_empty() {
                    sb.text_px(
                        text_x,
                        ty,
                        px,
                        WEIGHT_REGULAR,
                        FAMILY_SANS,
                        pal.text_muted,
                        &self.placeholder,
                    );
                }
            } else {
                // Trim offscreen leading characters so `draw_x` stays non-negative across both
                // legacy Value::Map and binary `scene_bin` paths while clipping smoothly.
                let mut start_char = char_index_at_x(&visual, self.scroll_x, px, WEIGHT_REGULAR);
                let mut start_px =
                    prefix_width(&visual, start_char, px, WEIGHT_REGULAR, FAMILY_SANS);
                while start_char > 0 && start_px > self.scroll_x {
                    start_char -= 1;
                    start_px = prefix_width(&visual, start_char, px, WEIGHT_REGULAR, FAMILY_SANS);
                }
                let mut rem = self.scroll_x.saturating_sub(start_px);
                let visual_chars = visual.chars().count();
                while rem > text_x && start_char < visual_chars {
                    start_char += 1;
                    start_px = prefix_width(&visual, start_char, px, WEIGHT_REGULAR, FAMILY_SANS);
                    rem = self.scroll_x.saturating_sub(start_px);
                }
                let byte_off = char_to_byte(&visual, start_char);
                let draw_x = text_x.saturating_sub(rem);
                if byte_off < visual.len() {
                    sb.text_px(
                        draw_x,
                        ty,
                        px,
                        WEIGHT_REGULAR,
                        FAMILY_SANS,
                        pal.text_primary,
                        &visual[byte_off..],
                    );
                }
            }

            // Crisp 2dp vertical accent caret bar (never fake '|').
            if self.focused {
                let caret_rel = caret_px
                    .saturating_sub(self.scroll_x)
                    .min(inner_w.saturating_sub(2));
                let caret_draw_x = text_x.saturating_add(caret_rel);
                let caret_h = (u64::from(px) + 4).min(rect.h.saturating_sub(8));
                let caret_y = rect.y + rect.h.saturating_sub(caret_h) / 2;
                sb.fill_rect(caret_draw_x, caret_y, 2, caret_h, pal.accent);
            }

            sb.pop_clip();
        }

        let input_w = if show_toggle {
            rect.w.saturating_sub(32)
        } else {
            rect.w
        };
        let node_text = if self.text.is_empty() {
            self.placeholder.as_str()
        } else {
            visual.as_str()
        };
        let node_value = if self.password && !self.reveal_password {
            ""
        } else {
            self.text.as_str()
        };
        let actions: &[&str] = if self.password {
            &[
                "focus",
                "click",
                "double_click",
                "triple_click",
                "drag",
                "set_value",
                "submit",
                "paste",
                "select_all",
                "password",
                "self_caret",
            ]
        } else {
            &[
                "focus",
                "click",
                "double_click",
                "triple_click",
                "drag",
                "set_value",
                "submit",
                "paste",
                "select_all",
                "self_caret",
            ]
        };
        sb.push_node(
            node_id,
            "text_input",
            name,
            node_text,
            node_value,
            self.focused,
            (rect.x, rect.y, input_w, rect.h),
            actions,
        );

        if let Some(tid) = toggle_node_id
            && self.password
        {
            let btn_w = 28u64;
            let btn_h = 28u64.min(rect.h.saturating_sub(4));
            let bx = rect.right().saturating_sub(btn_w + 4);
            let by = rect.y + rect.h.saturating_sub(btn_h) / 2;
            let icon_id = if self.reveal_password {
                icon::EYE_OFF
            } else {
                icon::EYE
            };
            let icon_sz: u16 = 15;
            let ix = bx + btn_w.saturating_sub(u64::from(icon_sz)) / 2;
            let iy = by + btn_h.saturating_sub(u64::from(icon_sz)) / 2;
            sb.icon(ix, iy, icon_sz, icon_id, pal.text_secondary);
            sb.push_node(
                tid,
                "button",
                "toggle_password_visibility",
                if self.reveal_password {
                    "Hide password"
                } else {
                    "Show password"
                },
                "",
                false,
                (bx, by, btn_w, btn_h),
                &["click"],
            );
        }
    }

    fn clamp_indices(&mut self) {
        let len = self.char_len();
        if self.caret > len {
            self.caret = len;
        }
        if let Some(a) = self.anchor {
            let clamped = a.min(len);
            self.anchor = (clamped != self.caret).then_some(clamped);
        }
    }

    fn move_caret_to(&mut self, next: usize, shift: bool) {
        if shift {
            if self.anchor.is_none() {
                self.anchor = Some(self.caret);
            }
            self.caret = next;
            if self.anchor == Some(self.caret) {
                self.anchor = None;
            }
        } else {
            self.caret = next;
            self.anchor = None;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CharClass {
    Space,
    Word,
    Punct,
}

fn classify(ch: char) -> CharClass {
    if ch.is_whitespace() {
        CharClass::Space
    } else if ch.is_alphanumeric() || ch == '_' {
        CharClass::Word
    } else {
        CharClass::Punct
    }
}

fn char_to_byte(s: &str, char_idx: usize) -> usize {
    if char_idx == 0 {
        return 0;
    }
    s.char_indices()
        .nth(char_idx)
        .map_or(s.len(), |(byte_idx, _)| byte_idx)
}

fn word_left_pos(s: &str, caret: usize) -> usize {
    let chars: Vec<char> = s.chars().collect();
    let mut pos = caret.min(chars.len());
    while pos > 0 && classify(chars[pos - 1]) == CharClass::Space {
        pos -= 1;
    }
    if pos == 0 {
        return 0;
    }
    let cls = classify(chars[pos - 1]);
    while pos > 0 && classify(chars[pos - 1]) == cls {
        pos -= 1;
    }
    pos
}

fn word_right_pos(s: &str, caret: usize) -> usize {
    let chars: Vec<char> = s.chars().collect();
    let len = chars.len();
    let mut pos = caret.min(len);
    while pos < len && classify(chars[pos]) == CharClass::Space {
        pos += 1;
    }
    if pos >= len {
        return len;
    }
    let cls = classify(chars[pos]);
    while pos < len && classify(chars[pos]) == cls {
        pos += 1;
    }
    pos
}

fn word_bounds_at(s: &str, idx: usize) -> (usize, usize) {
    let chars: Vec<char> = s.chars().collect();
    if chars.is_empty() {
        return (0, 0);
    }
    let pos = idx.min(chars.len() - 1);
    let cls = classify(chars[pos]);
    let mut lo = pos;
    while lo > 0 && classify(chars[lo - 1]) == cls {
        lo -= 1;
    }
    let mut hi = pos + 1;
    while hi < chars.len() && classify(chars[hi]) == cls {
        hi += 1;
    }
    (lo, hi)
}

fn parse_pointer_x(arg: &str) -> Option<(u64, bool)> {
    let trimmed = arg.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = trimmed.split(',');
    let x = parts.next()?.trim().parse::<u64>().ok()?;
    let _y = parts.next();
    let shift = parts
        .next()
        .is_some_and(|m| m.trim().eq_ignore_ascii_case("shift"));
    Some((x, shift))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rbus::Value;

    #[test]
    fn editing_word_jumps_selection_and_utf8_safety() {
        let mut f = TextFieldState::with_text("hello rustic world", "Type...");
        assert_eq!(f.caret, 18);

        f.move_word_left(false);
        assert_eq!(f.caret, 13);
        f.move_word_left(true);
        assert_eq!(f.selected_text(), "rustic ");

        f.insert_str("v6 ");
        assert_eq!(f.text, "hello v6 world");
        assert_eq!(f.caret, 9);

        f.move_home(false);
        assert_eq!(f.caret, 0);
        f.delete_word_forward();
        assert_eq!(f.text, " v6 world");
        f.move_end(false);
        f.delete_word_back();
        assert_eq!(f.text, " v6 ");

        // Multi-byte UTF-8 editing and backspace never panic.
        f.set_text("café");
        assert_eq!(f.char_len(), 4);
        assert!(f.backspace());
        assert_eq!(f.text, "caf");
        f.move_left(false);
        f.insert_str("ö");
        assert_eq!(f.text, "caöf");
        assert!(f.delete());
        assert_eq!(f.text, "caö");
    }

    #[test]
    fn mouse_selection_clipboard_and_password_masking() {
        let mut f = TextFieldState::with_text("alpha beta gamma", "");
        let beta_mid_x = prefix_width(&f.text, 8, TYPE_BODY, WEIGHT_REGULAR, FAMILY_SANS);
        f.double_click_at(beta_mid_x, TYPE_BODY, WEIGHT_REGULAR);
        assert_eq!(f.selected_text(), "beta");

        let copied = f.copy_text();
        assert_eq!(copied.as_deref(), Some("beta"));

        let cut = f.cut_text();
        assert_eq!(cut.as_deref(), Some("beta"));
        assert_eq!(f.text, "alpha  gamma");

        f.paste_text("DELTA");
        assert_eq!(f.text, "alpha DELTA gamma");

        // Drag selection from start to after "alpha".
        f.click_at(0, TYPE_BODY, WEIGHT_REGULAR, false);
        let alpha_end = prefix_width(&f.text, 5, TYPE_BODY, WEIGHT_REGULAR, FAMILY_SANS);
        f.drag_to(alpha_end, TYPE_BODY, WEIGHT_REGULAR);
        assert_eq!(f.selected_text(), "alpha");

        f.triple_click();
        assert_eq!(f.selected_text(), "alpha DELTA gamma");

        // Password mode masks display with real '•' bullets and refuses copy/cut while hidden.
        let mut pw = TextFieldState::password("Password");
        pw.set_text("s3cr3t");
        assert_eq!(pw.display_text(), "••••••");
        pw.select_all();
        assert_eq!(pw.copy_text(), None);
        assert_eq!(pw.cut_text(), None);
        pw.reveal_password = true;
        assert_eq!(pw.display_text(), "s3cr3t");
        assert_eq!(pw.copy_text().as_deref(), Some("s3cr3t"));
    }

    #[test]
    fn handle_action_and_render_emit_clip_caret_and_no_fake_pipe() {
        use core::cell::RefCell;
        let clip = RefCell::new(String::from("RusticOS"));
        let mut f = TextFieldState::new("Search...");
        let dispatch = |field: &mut TextFieldState, act: &str, arg: &str| {
            field.handle_action(
                act,
                arg,
                || Some(clip.borrow().clone()),
                |s| *clip.borrow_mut() = String::from(s),
            )
        };
        assert_eq!(
            dispatch(&mut f, "focus", ""),
            TextFieldOutcome::FocusChanged(true)
        );
        assert_eq!(
            dispatch(&mut f, "text", "Hello "),
            TextFieldOutcome::Changed
        );
        assert_eq!(
            dispatch(&mut f, "key_down", "Ctrl+V"),
            TextFieldOutcome::Changed
        );
        assert_eq!(f.text, "Hello RusticOS");
        assert_eq!(
            dispatch(&mut f, "key", "Shift+Home"),
            TextFieldOutcome::Changed
        );
        assert_eq!(f.selected_text(), "Hello RusticOS");
        assert_eq!(dispatch(&mut f, "key", "Ctrl+C"), TextFieldOutcome::Changed);
        assert_eq!(clip.borrow().as_str(), "Hello RusticOS");
        assert_eq!(
            dispatch(&mut f, "key", "Enter"),
            TextFieldOutcome::Submitted
        );

        let pal = ThemePalette::dark();
        let mut sb = SceneBuilder::new();
        f.render(
            &mut sb,
            42,
            "search_box",
            UiRect::new(20, 20, 200, 36),
            &pal,
            true,
        );
        let (nodes, cmds) = sb.finish("Input", 400, 200);
        assert_eq!(nodes.len(), 2);
        assert!(
            cmds.iter()
                .any(|c| c.get("kind").and_then(Value::as_str) == Some("push_clip"))
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("kind").and_then(Value::as_str) == Some("pop_clip"))
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("kind").and_then(Value::as_str) == Some("fill_rect"))
        );
        // Never append a fake '|' to rendered text!
        for c in &cmds {
            if let Some(txt) = c.get("text").and_then(Value::as_str) {
                assert!(
                    !txt.contains('|'),
                    "rendered text must never use fake '|' caret"
                );
            }
        }
    }

    #[test]
    fn password_render_with_reveal_toggle_emits_eye_button_and_redacts_node_value() {
        let pal = ThemePalette::dark();
        let mut pw = TextFieldState::password("Passphrase");
        pw.set_text("hunter2");
        pw.focused = true;
        let mut sb = SceneBuilder::new();
        pw.render_with_reveal_toggle(
            &mut sb,
            10,
            Some(11),
            "wifi_pass",
            UiRect::new(16, 40, 240, 36),
            &pal,
            false,
        );
        let (nodes, cmds) = sb.finish("Pass", 300, 120);
        assert_eq!(nodes.len(), 3); // root + input + toggle button
        assert_eq!(
            nodes[1].get("text").and_then(Value::as_str),
            Some("•••••••")
        );
        assert_eq!(nodes[1].get("value").and_then(Value::as_str), Some(""));
        assert!(
            cmds.iter()
                .any(|c| c.get("icon_id").and_then(Value::as_u64) == Some(u64::from(icon::EYE)))
        );
    }

    #[test]
    fn horizontal_scroll_tracks_caret_and_focus_changed_blurs_cleanly() {
        let pal = ThemePalette::dark();
        let mut f = TextFieldState::with_text(
            "https://rusticos.example.org/docs/desktop-v6/ui-kit/input-field-scroll",
            "URL",
        );
        f.focused = true;
        let mut sb = SceneBuilder::new_binary();
        f.render(&mut sb, 7, "url", UiRect::new(16, 8, 120, 34), &pal, false);
        assert!(
            f.scroll_x > 0,
            "long URL must scroll horizontally to keep caret visible"
        );

        f.move_home(false);
        f.render(&mut sb, 7, "url", UiRect::new(16, 8, 120, 34), &pal, false);
        assert_eq!(f.scroll_x, 0, "moving Home must pull scroll_x back to 0");

        let out = f.handle_action("focus_changed", "0", || None, |_| {});
        assert_eq!(out, TextFieldOutcome::FocusChanged(false));
        assert!(!f.focused);
    }

    #[test]
    fn password_text_events_and_triple_click_never_wipe_secret() {
        let mut pw = TextFieldState::password("Passphrase");
        pw.focused = true;
        for ch in ["s", "e", "c", "r", "e", "t"] {
            assert_eq!(
                pw.handle_action("text", ch, || None, |_| {}),
                TextFieldOutcome::Changed
            );
        }
        assert_eq!(pw.text, "secret");
        assert_eq!(pw.display_text(), "••••••");

        assert_eq!(
            pw.handle_action("key", "Shift+Left", || None, |_| {}),
            TextFieldOutcome::Changed
        );
        assert_eq!(
            pw.handle_action("key", "Backspace", || None, |_| {}),
            TextFieldOutcome::Changed
        );
        assert_eq!(pw.text, "secre");

        assert_eq!(
            pw.handle_action("triple_click", "24,14", || None, |_| {}),
            TextFieldOutcome::Changed
        );
        assert_eq!(pw.selection_range(), Some((0, 5)));
    }
}
