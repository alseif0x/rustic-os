// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` virtualized scroll state, `O(visible)` row culling,
//! compositor wheel/action handling, and calm `4dp` floating overlay scrollbars.

use core::ops::Range;

use super::layout::UiRect;
use super::scene::SceneBuilder;
use super::tokens::ThemePalette;

/// Floating overlay scrollbar pill width in logical `dp`.
pub const SCROLLBAR_THICKNESS: u64 = 4;
/// Minimum overlay scrollbar thumb length in logical `dp`.
pub const SCROLLBAR_MIN_THUMB: u64 = 24;

/// 2D scrollable viewport state tracking content extents, viewport extents, and clamped offsets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScrollState {
    pub offset_y: u64,
    pub offset_x: u64,
    pub content_h: u64,
    pub content_w: u64,
    pub viewport_h: u64,
    pub viewport_w: u64,
}

impl ScrollState {
    /// Creates a new scroll state initialized to `(0, 0)` for a viewport of `(viewport_w, viewport_h)`.
    pub const fn new(viewport_w: u64, viewport_h: u64) -> Self {
        Self {
            offset_y: 0,
            offset_x: 0,
            content_h: 0,
            content_w: 0,
            viewport_h,
            viewport_w,
        }
    }

    /// Updates content and viewport dimensions and clamps active offsets into valid bounds.
    pub fn set_metrics(
        &mut self,
        content_w: u64,
        content_h: u64,
        viewport_w: u64,
        viewport_h: u64,
    ) {
        self.content_w = content_w;
        self.content_h = content_h;
        self.viewport_w = viewport_w;
        self.viewport_h = viewport_h;
        self.clamp();
    }

    /// Maximum valid vertical scroll offset (`content_h.saturating_sub(viewport_h)`).
    pub const fn max_offset_y(&self) -> u64 {
        self.content_h.saturating_sub(self.viewport_h)
    }

    /// Maximum valid horizontal scroll offset (`content_w.saturating_sub(viewport_w)`).
    pub const fn max_offset_x(&self) -> u64 {
        self.content_w.saturating_sub(self.viewport_w)
    }

    /// Returns `true` when content vertically overflows the viewport.
    pub const fn can_scroll_y(&self) -> bool {
        self.viewport_h > 0 && self.content_h > self.viewport_h
    }

    /// Returns `true` when content horizontally overflows the viewport.
    pub const fn can_scroll_x(&self) -> bool {
        self.viewport_w > 0 && self.content_w > self.viewport_w
    }

    /// Clamps `offset_y` and `offset_x` to `[0, max_offset]`.
    pub fn clamp(&mut self) {
        self.offset_y = self.offset_y.min(self.max_offset_y());
        self.offset_x = self.offset_x.min(self.max_offset_x());
    }

    /// Adjusts `offset_y` by signed pixel delta `dy` (`+dy` scrolls down, `-dy` scrolls up),
    /// clamps into bounds, and returns `true` if `offset_y` changed.
    pub fn scroll_by(&mut self, dy: i64) -> bool {
        let prev = self.offset_y;
        self.offset_y = apply_signed_delta(self.offset_y, dy);
        self.clamp();
        self.offset_y != prev
    }

    /// Adjusts `offset_x` by signed pixel delta `dx` (`+dx` scrolls right, `-dx` scrolls left),
    /// clamps into bounds, and returns `true` if `offset_x` changed.
    pub fn scroll_x_by(&mut self, dx: i64) -> bool {
        let prev = self.offset_x;
        self.offset_x = apply_signed_delta(self.offset_x, dx);
        self.clamp();
        self.offset_x != prev
    }

    /// Ensures the vertical span `[item_y, item_y + item_h)` is visible within the viewport,
    /// returning `true` if `offset_y` changed.
    pub fn scroll_into_view(&mut self, item_y: u64, item_h: u64) -> bool {
        let prev = self.offset_y;
        if self.viewport_h == 0 {
            return false;
        }
        let item_bottom = item_y.saturating_add(item_h);
        if item_y < self.offset_y {
            self.offset_y = item_y;
        } else if item_bottom > self.offset_y.saturating_add(self.viewport_h) {
            self.offset_y = item_bottom.saturating_sub(self.viewport_h);
        }
        self.clamp();
        self.offset_y != prev
    }

    /// Computes the half-open index range of uniform-height rows visible in the viewport for
    /// `O(visible)` scene emission.
    pub fn visible_range(&self, row_h: u64, count: usize) -> Range<usize> {
        if row_h == 0 || count == 0 || self.viewport_h == 0 {
            return 0..0;
        }
        let first = (self.offset_y / row_h) as usize;
        if first >= count {
            return count..count;
        }
        let end_px = self.offset_y.saturating_add(self.viewport_h);
        let last = (end_px.div_ceil(row_h) as usize).min(count);
        first..last
    }

    /// Applies a compositor UI scroll action (`"scroll"`, `"scroll_h"`, `"scroll_up"`,
    /// `"scroll_down"`, `"scroll_left"`, `"scroll_right"`, `"page_up"`, `"page_down"`).
    ///
    /// Follows the RusticOS compositor convention for `"scroll"`: positive integer `delta`
    /// scrolls up (towards offset 0) and negative `delta` scrolls down. Returns `true` when the
    /// scroll offset actually moved.
    pub fn handle_scroll_action(&mut self, action: &str, arg: &str, step_px: u64) -> bool {
        let step = step_px.max(1) as i64;
        match action {
            "scroll" => {
                let trimmed = arg.trim();
                if trimmed.eq_ignore_ascii_case("up") {
                    self.scroll_by(-step)
                } else if trimmed.eq_ignore_ascii_case("down") {
                    self.scroll_by(step)
                } else if let Ok(delta) = trimmed.parse::<i64>() {
                    if delta == 0 {
                        false
                    } else {
                        self.scroll_by(delta.saturating_neg().saturating_mul(step))
                    }
                } else {
                    false
                }
            }
            "scroll_h" => {
                let trimmed = arg.trim();
                if trimmed.eq_ignore_ascii_case("left") {
                    self.scroll_x_by(-step)
                } else if trimmed.eq_ignore_ascii_case("right") {
                    self.scroll_x_by(step)
                } else if let Ok(delta) = trimmed.parse::<i64>() {
                    if delta == 0 {
                        false
                    } else {
                        self.scroll_x_by(delta.saturating_mul(step))
                    }
                } else {
                    false
                }
            }
            "scroll_up" => self.scroll_by(-step),
            "scroll_down" => self.scroll_by(step),
            "scroll_left" => self.scroll_x_by(-step),
            "scroll_right" => self.scroll_x_by(step),
            "page_up" => {
                let page = self.viewport_h.max(step_px) as i64;
                self.scroll_by(-page)
            }
            "page_down" => {
                let page = self.viewport_h.max(step_px) as i64;
                self.scroll_by(page)
            }
            _ => false,
        }
    }

    /// Computes the geometry of the vertical `4dp` floating overlay thumb pill inside `viewport`,
    /// or `None` when vertical scrolling is unnecessary.
    pub fn vertical_thumb_rect(&self, viewport: UiRect) -> Option<UiRect> {
        if !self.can_scroll_y() || viewport.w < 10 || viewport.h < 16 {
            return None;
        }
        let margin_y = 4u64;
        let track_h = viewport.h.saturating_sub(margin_y * 2);
        if track_h == 0 {
            return None;
        }
        let min_thumb = SCROLLBAR_MIN_THUMB.min(track_h);
        let prop_h = track_h.saturating_mul(self.viewport_h) / self.content_h.max(1);
        let thumb_h = prop_h.clamp(min_thumb, track_h);
        let travel = track_h.saturating_sub(thumb_h);
        let max_off = self.max_offset_y().max(1);
        let clamped_off = self.offset_y.min(max_off);
        let thumb_y = viewport
            .y
            .saturating_add(margin_y)
            .saturating_add(travel.saturating_mul(clamped_off) / max_off);
        let thumb_x = viewport.right().saturating_sub(SCROLLBAR_THICKNESS + 3);
        Some(UiRect::new(thumb_x, thumb_y, SCROLLBAR_THICKNESS, thumb_h))
    }

    /// Draws the calm `4dp` floating pill vertical overlay scrollbar inside `viewport` when
    /// `content_h > viewport_h`.
    pub fn draw_scrollbar(&self, sb: &mut SceneBuilder, viewport: UiRect, pal: &ThemePalette) {
        if let Some(thumb) = self.vertical_thumb_rect(viewport) {
            let color = scrollbar_thumb_color(pal);
            sb.rounded_rect(thumb.x, thumb.y, thumb.w, thumb.h, 2, color);
        }
    }

    /// Draws a matching `4dp` floating pill horizontal overlay scrollbar inside `viewport` when
    /// `content_w > viewport_w`.
    pub fn draw_horizontal_scrollbar(
        &self,
        sb: &mut SceneBuilder,
        viewport: UiRect,
        pal: &ThemePalette,
    ) {
        if !self.can_scroll_x() || viewport.w < 16 || viewport.h < 10 {
            return;
        }
        let margin_x = 4u64;
        let track_w = viewport.w.saturating_sub(margin_x * 2);
        if track_w == 0 {
            return;
        }
        let min_thumb = SCROLLBAR_MIN_THUMB.min(track_w);
        let prop_w = track_w.saturating_mul(self.viewport_w) / self.content_w.max(1);
        let thumb_w = prop_w.clamp(min_thumb, track_w);
        let travel = track_w.saturating_sub(thumb_w);
        let max_off = self.max_offset_x().max(1);
        let clamped_off = self.offset_x.min(max_off);
        let thumb_x = viewport
            .x
            .saturating_add(margin_x)
            .saturating_add(travel.saturating_mul(clamped_off) / max_off);
        let thumb_y = viewport.bottom().saturating_sub(SCROLLBAR_THICKNESS + 3);
        sb.rounded_rect(
            thumb_x,
            thumb_y,
            thumb_w,
            SCROLLBAR_THICKNESS,
            2,
            scrollbar_thumb_color(pal),
        );
    }
}

const fn scrollbar_thumb_color(pal: &ThemePalette) -> u32 {
    let alpha: u32 = if pal.dark { 0x88 } else { 0x70 };
    (pal.text_muted & 0x00FF_FFFF) | (alpha << 24)
}

const fn apply_signed_delta(current: u64, delta: i64) -> u64 {
    if delta >= 0 {
        current.saturating_add(delta as u64)
    } else {
        current.saturating_sub(delta.unsigned_abs())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scroll_clamping_actions_visible_range_and_into_view() {
        let mut s = ScrollState::new(400, 200);
        s.set_metrics(800, 1000, 400, 200);
        assert!(s.can_scroll_y());
        assert!(s.can_scroll_x());
        assert_eq!(s.max_offset_y(), 800);
        assert_eq!(s.max_offset_x(), 400);

        // Compositor wheel down = negative delta -> increases offset_y.
        assert!(s.handle_scroll_action("scroll", "-2", 40));
        assert_eq!(s.offset_y, 80);
        // Compositor wheel up = positive delta -> decreases offset_y.
        assert!(s.handle_scroll_action("scroll", "1", 40));
        assert_eq!(s.offset_y, 40);
        // Scrolling above 0 clamps cleanly.
        assert!(s.scroll_by(-500));
        assert_eq!(s.offset_y, 0);
        assert!(!s.scroll_by(-10));

        // Horizontal scroll actions.
        assert!(s.handle_scroll_action("scroll_h", "3", 30));
        assert_eq!(s.offset_x, 90);
        assert!(s.handle_scroll_action("scroll_left", "", 30));
        assert_eq!(s.offset_x, 60);

        // scroll_into_view brings offscreen items into viewport.
        assert!(s.scroll_into_view(500, 48));
        assert_eq!(s.offset_y, 348);
        assert!(!s.scroll_into_view(400, 48));
        assert!(s.scroll_into_view(120, 48));
        assert_eq!(s.offset_y, 120);

        // O(visible) range calculation includes partially visible bottom row.
        // offset_y = 120, viewport_h = 200 -> [120..320), row_h = 48 -> rows 2..7.
        assert_eq!(s.visible_range(48, 50), 2..7);
        assert_eq!(s.visible_range(48, 5), 2..5);
        assert_eq!(s.visible_range(0, 50), 0..0);
    }

    #[test]
    fn scrollbar_draws_4dp_floating_pill_only_when_overflowing() {
        let pal = ThemePalette::dark();
        let vp = UiRect::new(20, 50, 300, 200);

        let mut fit = ScrollState::new(300, 200);
        fit.set_metrics(300, 180, 300, 200);
        let mut sb = SceneBuilder::new();
        fit.draw_scrollbar(&mut sb, vp, &pal);
        assert_eq!(sb.cmd_count(), 0);

        let mut over = ScrollState::new(300, 200);
        over.set_metrics(300, 1000, 300, 200);
        over.scroll_by(400);
        let thumb = over.vertical_thumb_rect(vp).expect("thumb visible");
        assert_eq!(thumb.w, 4);
        assert!(thumb.h >= SCROLLBAR_MIN_THUMB);
        assert!(thumb.y > vp.y && thumb.bottom() < vp.bottom());
        over.draw_scrollbar(&mut sb, vp, &pal);
        assert_eq!(sb.cmd_count(), 1);
    }
}
