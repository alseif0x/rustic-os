// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` declarative layout geometry primitives
//! (`UiRect`, `EdgeInsets`, `VStack`, `HStack`, `Grid`, `Clamp`, `SplitView`) for RusticOS v6.

use alloc::vec::Vec;

use super::themes::CLAMP_MAX_W;

/// Rectangular padding / margin insets in logical `dp`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EdgeInsets {
    pub top: u64,
    pub right: u64,
    pub bottom: u64,
    pub left: u64,
}

impl EdgeInsets {
    pub const fn new(top: u64, right: u64, bottom: u64, left: u64) -> Self {
        Self {
            top,
            right,
            bottom,
            left,
        }
    }

    pub const fn zero() -> Self {
        Self::new(0, 0, 0, 0)
    }

    pub const fn all(v: u64) -> Self {
        Self::new(v, v, v, v)
    }

    pub const fn symmetric(horizontal: u64, vertical: u64) -> Self {
        Self::new(vertical, horizontal, vertical, horizontal)
    }

    pub const fn horizontal(&self) -> u64 {
        self.left.saturating_add(self.right)
    }

    pub const fn vertical(&self) -> u64 {
        self.top.saturating_add(self.bottom)
    }
}

/// Axis-aligned rectangle in logical `dp` (`u64` coordinates matching `SceneBuilder`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UiRect {
    pub x: u64,
    pub y: u64,
    pub w: u64,
    pub h: u64,
}

impl UiRect {
    pub const fn new(x: u64, y: u64, w: u64, h: u64) -> Self {
        Self { x, y, w, h }
    }

    pub const fn from_size(w: u64, h: u64) -> Self {
        Self { x: 0, y: 0, w, h }
    }

    pub const fn zero() -> Self {
        Self::new(0, 0, 0, 0)
    }

    pub const fn right(&self) -> u64 {
        self.x.saturating_add(self.w)
    }

    pub const fn bottom(&self) -> u64 {
        self.y.saturating_add(self.h)
    }

    pub const fn center_x(&self) -> u64 {
        self.x.saturating_add(self.w / 2)
    }

    pub const fn center_y(&self) -> u64 {
        self.y.saturating_add(self.h / 2)
    }

    pub const fn is_empty(&self) -> bool {
        self.w == 0 || self.h == 0
    }

    pub const fn as_tuple(&self) -> (u64, u64, u64, u64) {
        (self.x, self.y, self.w, self.h)
    }

    /// Returns a shrunk rectangle inset by `insets`, saturating widths/heights at zero.
    pub const fn inset(&self, insets: EdgeInsets) -> Self {
        let w = self.w.saturating_sub(insets.horizontal());
        let h = self.h.saturating_sub(insets.vertical());
        let x = self.x.saturating_add(if insets.left <= self.w {
            insets.left
        } else {
            self.w
        });
        let y = self.y.saturating_add(if insets.top <= self.h {
            insets.top
        } else {
            self.h
        });
        Self { x, y, w, h }
    }

    /// Uniformly insets all four edges by `pad`.
    pub const fn inset_uniform(&self, pad: u64) -> Self {
        self.inset(EdgeInsets::all(pad))
    }

    /// Symmetrically insets horizontal edges by `pad_x` and vertical edges by `pad_y`.
    pub const fn inset_xy(&self, pad_x: u64, pad_y: u64) -> Self {
        self.inset(EdgeInsets::symmetric(pad_x, pad_y))
    }

    /// Splits off a left slice of width `w` (clamped to `self.w`), returning `(left, rest)`.
    pub const fn split_left(&self, w: u64) -> (Self, Self) {
        let take = if w <= self.w { w } else { self.w };
        let left = Self::new(self.x, self.y, take, self.h);
        let rest = Self::new(
            self.x.saturating_add(take),
            self.y,
            self.w.saturating_sub(take),
            self.h,
        );
        (left, rest)
    }

    /// Splits off a right slice of width `w` (clamped to `self.w`), returning `(rest, right)`.
    pub const fn split_right(&self, w: u64) -> (Self, Self) {
        let take = if w <= self.w { w } else { self.w };
        let rest_w = self.w.saturating_sub(take);
        let rest = Self::new(self.x, self.y, rest_w, self.h);
        let right = Self::new(self.x.saturating_add(rest_w), self.y, take, self.h);
        (rest, right)
    }

    /// Splits off a top slice of height `h` (clamped to `self.h`), returning `(top, rest)`.
    pub const fn split_top(&self, h: u64) -> (Self, Self) {
        let take = if h <= self.h { h } else { self.h };
        let top = Self::new(self.x, self.y, self.w, take);
        let rest = Self::new(
            self.x,
            self.y.saturating_add(take),
            self.w,
            self.h.saturating_sub(take),
        );
        (top, rest)
    }

    /// Splits off a bottom slice of height `h` (clamped to `self.h`), returning `(rest, bottom)`.
    pub const fn split_bottom(&self, h: u64) -> (Self, Self) {
        let take = if h <= self.h { h } else { self.h };
        let rest_h = self.h.saturating_sub(take);
        let rest = Self::new(self.x, self.y, self.w, rest_h);
        let bottom = Self::new(self.x, self.y.saturating_add(rest_h), self.w, take);
        (rest, bottom)
    }

    /// Returns `true` if `(px, py)` lies strictly inside `[x, x+w) × [y, y+h)`.
    pub const fn contains(&self, px: u64, py: u64) -> bool {
        px >= self.x && px < self.right() && py >= self.y && py < self.bottom()
    }

    /// Returns the non-empty intersection of `self` and `other`, or `None` if disjoint.
    pub const fn intersect(&self, other: Self) -> Option<Self> {
        let x0 = if self.x >= other.x { self.x } else { other.x };
        let y0 = if self.y >= other.y { self.y } else { other.y };
        let r0 = self.right();
        let r1 = other.right();
        let x1 = if r0 <= r1 { r0 } else { r1 };
        let b0 = self.bottom();
        let b1 = other.bottom();
        let y1 = if b0 <= b1 { b0 } else { b1 };
        if x1 <= x0 || y1 <= y0 {
            None
        } else {
            Some(Self::new(x0, y0, x1 - x0, y1 - y0))
        }
    }

    /// Translates the rectangle origin by signed offsets `(dx, dy)`, clamping at `0`.
    pub const fn translate(&self, dx: i64, dy: i64) -> Self {
        let x = if dx >= 0 {
            self.x.saturating_add(dx as u64)
        } else {
            self.x.saturating_sub(dx.unsigned_abs())
        };
        let y = if dy >= 0 {
            self.y.saturating_add(dy as u64)
        } else {
            self.y.saturating_sub(dy.unsigned_abs())
        };
        Self::new(x, y, self.w, self.h)
    }
}

/// Top-to-bottom (and optional bottom-up) vertical stack allocator with fixed inter-item spacing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VStack {
    bounds: UiRect,
    top_y: u64,
    bottom_y: u64,
    gap: u64,
    top_count: usize,
    bottom_count: usize,
}

impl VStack {
    pub const fn new(bounds: UiRect, gap: u64) -> Self {
        Self {
            bounds,
            top_y: bounds.y,
            bottom_y: bounds.bottom(),
            gap,
            top_count: 0,
            bottom_count: 0,
        }
    }

    /// Allocates the next top-down slice of height `height` (clamped to remaining space).
    pub fn take(&mut self, height: u64) -> UiRect {
        let pad = if self.top_count > 0 { self.gap } else { 0 };
        let start = self.top_y.saturating_add(pad).min(self.bottom_y);
        let avail = self.bottom_y.saturating_sub(start);
        let h = height.min(avail);
        self.top_y = start.saturating_add(h);
        self.top_count += 1;
        UiRect::new(self.bounds.x, start, self.bounds.w, h)
    }

    /// Allocates a bottom-anchored slice of height `height` (clamped to remaining space).
    pub fn take_bottom(&mut self, height: u64) -> UiRect {
        let pad = if self.bottom_count > 0 { self.gap } else { 0 };
        let end = self.bottom_y.saturating_sub(pad).max(self.top_y);
        let avail = end.saturating_sub(self.top_y);
        let h = height.min(avail);
        let start = end.saturating_sub(h);
        self.bottom_y = start;
        self.bottom_count += 1;
        UiRect::new(self.bounds.x, start, self.bounds.w, h)
    }

    /// Inserts explicit extra vertical spacing without allocating an item.
    pub fn spacer(&mut self, height: u64) {
        self.top_y = self.top_y.saturating_add(height).min(self.bottom_y);
    }

    /// Returns the remaining unallocated vertical space between top and bottom cursors.
    pub const fn remaining(&self) -> UiRect {
        let top_pad = if self.top_count > 0 { self.gap } else { 0 };
        let bot_pad = if self.bottom_count > 0 { self.gap } else { 0 };
        let start = self.top_y.saturating_add(top_pad);
        let end = self.bottom_y.saturating_sub(bot_pad);
        if end <= start {
            UiRect::new(self.bounds.x, self.top_y, self.bounds.w, 0)
        } else {
            UiRect::new(self.bounds.x, start, self.bounds.w, end - start)
        }
    }

    /// Returns total top-down height consumed since creation (useful for `ScrollState::content_h`).
    pub const fn used_height(&self) -> u64 {
        self.top_y.saturating_sub(self.bounds.y)
    }
}

/// Left-to-right (and optional right-to-left) horizontal stack allocator with fixed spacing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HStack {
    bounds: UiRect,
    left_x: u64,
    right_x: u64,
    gap: u64,
    left_count: usize,
    right_count: usize,
}

impl HStack {
    pub const fn new(bounds: UiRect, gap: u64) -> Self {
        Self {
            bounds,
            left_x: bounds.x,
            right_x: bounds.right(),
            gap,
            left_count: 0,
            right_count: 0,
        }
    }

    /// Allocates the next left-to-right slice of width `width`.
    pub fn take(&mut self, width: u64) -> UiRect {
        let pad = if self.left_count > 0 { self.gap } else { 0 };
        let start = self.left_x.saturating_add(pad).min(self.right_x);
        let avail = self.right_x.saturating_sub(start);
        let w = width.min(avail);
        self.left_x = start.saturating_add(w);
        self.left_count += 1;
        UiRect::new(start, self.bounds.y, w, self.bounds.h)
    }

    /// Allocates a right-anchored slice of width `width`.
    pub fn take_right(&mut self, width: u64) -> UiRect {
        let pad = if self.right_count > 0 { self.gap } else { 0 };
        let end = self.right_x.saturating_sub(pad).max(self.left_x);
        let avail = end.saturating_sub(self.left_x);
        let w = width.min(avail);
        let start = end.saturating_sub(w);
        self.right_x = start;
        self.right_count += 1;
        UiRect::new(start, self.bounds.y, w, self.bounds.h)
    }

    /// Inserts explicit extra horizontal spacing without allocating an item.
    pub fn spacer(&mut self, width: u64) {
        self.left_x = self.left_x.saturating_add(width).min(self.right_x);
    }

    /// Returns the remaining unallocated horizontal space between left and right cursors.
    pub const fn remaining(&self) -> UiRect {
        let left_pad = if self.left_count > 0 { self.gap } else { 0 };
        let right_pad = if self.right_count > 0 { self.gap } else { 0 };
        let start = self.left_x.saturating_add(left_pad);
        let end = self.right_x.saturating_sub(right_pad);
        if end <= start {
            UiRect::new(self.left_x, self.bounds.y, 0, self.bounds.h)
        } else {
            UiRect::new(start, self.bounds.y, end - start, self.bounds.h)
        }
    }

    /// Splits the remaining horizontal region into `count` equal-width columns separated by `gap`.
    pub fn split_equal(&self, count: usize) -> Vec<UiRect> {
        if count == 0 {
            return Vec::new();
        }
        let rem = self.remaining();
        let total_gaps = self.gap.saturating_mul((count - 1) as u64);
        let usable = rem.w.saturating_sub(total_gaps);
        let base_w = usable / (count as u64);
        let extra = usable % (count as u64);
        let mut out = Vec::with_capacity(count);
        let mut x = rem.x;
        for i in 0..count {
            let w = base_w + u64::from((i as u64) < extra);
            out.push(UiRect::new(x, rem.y, w, rem.h));
            x = x.saturating_add(w).saturating_add(self.gap);
        }
        out
    }

    /// Splits the remaining horizontal region proportionally by `weights`, separated by `gap`.
    pub fn split_weights(&self, weights: &[u64]) -> Vec<UiRect> {
        if weights.is_empty() {
            return Vec::new();
        }
        let rem = self.remaining();
        let total_gaps = self.gap.saturating_mul((weights.len() - 1) as u64);
        let usable = rem.w.saturating_sub(total_gaps);
        let sum_w: u64 = weights.iter().copied().sum();
        if sum_w == 0 {
            return self.split_equal(weights.len());
        }
        let mut out = Vec::with_capacity(weights.len());
        let mut x = rem.x;
        let mut consumed = 0u64;
        for (idx, &wt) in weights.iter().enumerate() {
            let w = if idx + 1 == weights.len() {
                usable.saturating_sub(consumed)
            } else {
                usable.saturating_mul(wt) / sum_w
            };
            consumed = consumed.saturating_add(w);
            out.push(UiRect::new(x, rem.y, w, rem.h));
            x = x.saturating_add(w).saturating_add(self.gap);
        }
        out
    }
}

/// Fixed-column uniform grid layout allocator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grid {
    pub bounds: UiRect,
    pub cols: usize,
    pub col_gap: u64,
    pub row_gap: u64,
    pub row_h: u64,
}

impl Grid {
    pub const fn new(bounds: UiRect, cols: usize, col_gap: u64, row_gap: u64, row_h: u64) -> Self {
        Self {
            bounds,
            cols: if cols == 0 { 1 } else { cols },
            col_gap,
            row_gap,
            row_h,
        }
    }

    /// Returns the width of each grid column.
    pub const fn cell_width(&self) -> u64 {
        let total_gaps = self.col_gap.saturating_mul((self.cols - 1) as u64);
        self.bounds.w.saturating_sub(total_gaps) / (self.cols as u64)
    }

    /// Returns the rectangle for grid cell `(row, col)`.
    pub const fn cell_rc(&self, row: usize, col: usize) -> UiRect {
        let cw = self.cell_width();
        let x = self
            .bounds
            .x
            .saturating_add((col as u64).saturating_mul(cw.saturating_add(self.col_gap)));
        let y = self
            .bounds
            .y
            .saturating_add((row as u64).saturating_mul(self.row_h.saturating_add(self.row_gap)));
        UiRect::new(x, y, cw, self.row_h)
    }

    /// Returns the rectangle for linear item `index` (`row = index / cols`, `col = index % cols`).
    pub const fn cell(&self, index: usize) -> UiRect {
        self.cell_rc(index / self.cols, index % self.cols)
    }

    /// Computes total vertical height needed to display `item_count` cells.
    pub const fn total_height(&self, item_count: usize) -> u64 {
        if item_count == 0 {
            return 0;
        }
        let rows = item_count.div_ceil(self.cols) as u64;
        rows.saturating_mul(self.row_h)
            .saturating_add(rows.saturating_sub(1).saturating_mul(self.row_gap))
    }
}

/// Horizontally centered content-width clamp (libadwaita `AdwClamp`, default `640dp`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clamp {
    pub max_w: u64,
    pub min_margin_x: u64,
}

impl Default for Clamp {
    fn default() -> Self {
        Self::new(CLAMP_MAX_W)
    }
}

impl Clamp {
    pub const fn new(max_w: u64) -> Self {
        Self {
            max_w,
            min_margin_x: 0,
        }
    }

    pub const fn with_margin(max_w: u64, min_margin_x: u64) -> Self {
        Self {
            max_w,
            min_margin_x,
        }
    }

    /// Returns a horizontally centered child rectangle inside `bounds` clamped to `self.max_w`.
    pub const fn apply(&self, bounds: UiRect) -> UiRect {
        let avail_w = bounds.w.saturating_sub(self.min_margin_x.saturating_mul(2));
        let w = if avail_w <= self.max_w {
            avail_w
        } else {
            self.max_w
        };
        let x = bounds.x.saturating_add(bounds.w.saturating_sub(w) / 2);
        UiRect::new(x, bounds.y, w, bounds.h)
    }
}

/// Responsive two-pane navigation split view that collapses its sidebar on narrow viewports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SplitView {
    pub sidebar_w: u64,
    pub collapse_below: u64,
}

impl SplitView {
    pub const fn new(sidebar_w: u64, collapse_below: u64) -> Self {
        Self {
            sidebar_w,
            collapse_below,
        }
    }

    /// Computes `(Some(sidebar_rect), main_rect)` when `bounds.w >= self.collapse_below` and wide
    /// enough to host the sidebar, or `(None, bounds)` when collapsed on narrow windows.
    pub const fn layout(&self, bounds: UiRect) -> (Option<UiRect>, UiRect) {
        if bounds.w < self.collapse_below || self.sidebar_w == 0 || bounds.w <= self.sidebar_w {
            (None, bounds)
        } else {
            let (side, main) = bounds.split_left(self.sidebar_w);
            (Some(side), main)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rect_splits_insets_contains_and_intersect() {
        let r = UiRect::new(10, 20, 200, 100);
        assert_eq!(
            r.inset(EdgeInsets::symmetric(12, 8)),
            UiRect::new(22, 28, 176, 84)
        );
        assert_eq!(r.inset_uniform(500).w, 0);

        let (left, right_rem) = r.split_left(60);
        assert_eq!(left, UiRect::new(10, 20, 60, 100));
        assert_eq!(right_rem, UiRect::new(70, 20, 140, 100));

        let (left_rem, right) = r.split_right(50);
        assert_eq!(left_rem, UiRect::new(10, 20, 150, 100));
        assert_eq!(right, UiRect::new(160, 20, 50, 100));

        let (top, bot_rem) = r.split_top(30);
        assert_eq!(top, UiRect::new(10, 20, 200, 30));
        assert_eq!(bot_rem, UiRect::new(10, 50, 200, 70));

        let (top_rem, bot) = r.split_bottom(25);
        assert_eq!(top_rem, UiRect::new(10, 20, 200, 75));
        assert_eq!(bot, UiRect::new(10, 95, 200, 25));

        assert!(r.contains(10, 20));
        assert!(r.contains(209, 119));
        assert!(!r.contains(210, 119));
        assert!(!r.contains(9, 20));

        assert_eq!(
            r.intersect(UiRect::new(100, 50, 200, 100)),
            Some(UiRect::new(100, 50, 110, 70))
        );
        assert_eq!(r.intersect(UiRect::new(300, 50, 10, 10)), None);
    }

    #[test]
    fn vstack_hstack_grid_clamp_and_split_view_behave_deterministically() {
        let area = UiRect::new(0, 0, 800, 600);
        let mut vs = VStack::new(area, 8);
        assert_eq!(vs.take(46), UiRect::new(0, 0, 800, 46));
        assert_eq!(vs.take(48), UiRect::new(0, 54, 800, 48));
        assert_eq!(vs.take_bottom(28), UiRect::new(0, 572, 800, 28));
        assert_eq!(vs.remaining(), UiRect::new(0, 110, 800, 454));
        assert_eq!(vs.used_height(), 102);

        let mut hs = HStack::new(UiRect::new(10, 20, 300, 40), 10);
        assert_eq!(hs.take(50), UiRect::new(10, 20, 50, 40));
        assert_eq!(hs.take_right(40), UiRect::new(270, 20, 40, 40));
        let cols = hs.split_equal(2);
        assert_eq!(cols.len(), 2);
        assert_eq!(cols[0].w + cols[1].w + 10, hs.remaining().w);

        let weighted = HStack::new(UiRect::new(0, 0, 310, 30), 10).split_weights(&[1, 2]);
        assert_eq!(weighted[0], UiRect::new(0, 0, 100, 30));
        assert_eq!(weighted[1], UiRect::new(110, 0, 200, 30));

        let grid = Grid::new(UiRect::new(16, 16, 320, 400), 3, 10, 12, 60);
        assert_eq!(grid.cell_width(), 100);
        assert_eq!(grid.cell(0), UiRect::new(16, 16, 100, 60));
        assert_eq!(grid.cell(1), UiRect::new(126, 16, 100, 60));
        assert_eq!(grid.cell(3), UiRect::new(16, 88, 100, 60));
        assert_eq!(grid.total_height(4), 132);

        let clamped = Clamp::default().apply(UiRect::new(0, 46, 1000, 500));
        assert_eq!(clamped, UiRect::new(180, 46, 640, 500));
        let narrow_clamp = Clamp::with_margin(640, 16).apply(UiRect::new(0, 0, 400, 300));
        assert_eq!(narrow_clamp, UiRect::new(16, 0, 368, 300));

        let sv = SplitView::new(216, 640);
        let (wide_side, wide_main) = sv.layout(UiRect::new(0, 0, 800, 600));
        assert_eq!(wide_side, Some(UiRect::new(0, 0, 216, 600)));
        assert_eq!(wide_main, UiRect::new(216, 0, 584, 600));
        let (narrow_side, narrow_main) = sv.layout(UiRect::new(0, 0, 520, 600));
        assert_eq!(narrow_side, None);
        assert_eq!(narrow_main, UiRect::new(0, 0, 520, 600));
    }
}
