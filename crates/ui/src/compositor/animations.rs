// SPDX-License-Identifier: Apache-2.0
//! 60 FPS dirty-rect-union fixed-point `Q16` spring animations (`SpringRect`) for
//! window open, geometry (maximize/restore/snap/tile), minimize/restore, and
//! Quick Settings / Notification Center popover transitions.

#![forbid(unsafe_code)]

use crate::anim::{Q16_ONE, Spring1D, clamp_q16};
use crate::semantic::WindowId;
use crate::shadow::ShadowElevation;
use crate::surface::Rect;

use super::shell_bar::{pinned_index_for_window, unpinned_tile_rects};
use super::shell_theme::{ShellLayoutMode, dp};
use super::{Desktop, WIN_FLAG_FULLSCREEN, WIN_FLAG_OVERLAY, Window};

/// Maximum concurrent bounded window/popover spring animations tracked by [`Desktop`].
pub const MAX_SPRING_ANIMS: usize = 8;

/// Critically damped frequency (`Q16`, `h = 64/1024`) for window open (`0.94 -> 1.0`, ~150 ms).
pub const SPRING_OMEGA_OPEN_Q16: i32 = 4_096;

/// Critically damped frequency (`Q16`, `h = 64/1024`) for geometry/snap/tile/minimize (~160-195 ms).
pub const SPRING_OMEGA_GEOM_Q16: i32 = 4_096;

/// Critically damped frequency (`Q16`, `h = 72/1024`) for popover vertical slide (~110 ms).
pub const SPRING_OMEGA_POPOVER_Q16: i32 = 4_608;

/// Subtle vertical travel (`12dp -> 0dp`) for Quick Settings & Notification Center popovers.
pub const POPOVER_SLIDE_DP: u32 = 12;

/// Scales `bounds` around its center by rational factor `num / den` (zero floats).
pub const fn scale_rect_centered(bounds: Rect, num: u32, den: u32) -> Rect {
    if den == 0 || bounds.w == 0 || bounds.h == 0 {
        return bounds;
    }
    let scaled_w = ((bounds.w as u64 * num as u64 + (den as u64 / 2)) / den as u64) as u32;
    let scaled_h = ((bounds.h as u64 * num as u64 + (den as u64 / 2)) / den as u64) as u32;
    let w = if scaled_w < 16 {
        if bounds.w < 16 { bounds.w } else { 16 }
    } else {
        scaled_w
    };
    let h = if scaled_h < 16 {
        if bounds.h < 16 { bounds.h } else { 16 }
    } else {
        scaled_h
    };
    let dx = (bounds.w as i64 - w as i64) / 2;
    let dy = (bounds.h as i64 - h as i64) / 2;
    Rect::new(
        bounds.x.saturating_add(dx as i32),
        bounds.y.saturating_add(dy as i32),
        w,
        h,
    )
}

/// Critically damped fixed-point `Q16` spring over `[x, y, w, h]` plus optional `alpha_q16`.
///
/// Uses [`Spring1D`] unconditionally stable implicit Euler (zero floating-point math, zero
/// overshoot from rest, guaranteed convergence within `<= 240 ms`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpringRect {
    x: Spring1D,
    y: Spring1D,
    w: Spring1D,
    h: Spring1D,
    alpha: Option<Spring1D>,
    prev_rect: Rect,
}

impl SpringRect {
    /// Creates a new rectangle spring from `from` to `to` with natural frequency `omega_q16`.
    /// Settles instantaneously at `to` when `reduced_motion` is `true` or `from == to`.
    pub fn new(from: Rect, to: Rect, omega_q16: i32, reduced_motion: bool) -> Self {
        let mut x = Spring1D::with_omega(from.x, omega_q16);
        let mut y = Spring1D::with_omega(from.y, omega_q16);
        let mut w = Spring1D::with_omega(from.w as i32, omega_q16);
        let mut h = Spring1D::with_omega(from.h as i32, omega_q16);
        x.set_target(to.x, reduced_motion);
        y.set_target(to.y, reduced_motion);
        w.set_target(to.w as i32, reduced_motion);
        h.set_target(to.h as i32, reduced_motion);
        let prev_rect = if reduced_motion { to } else { from };
        Self {
            x,
            y,
            w,
            h,
            alpha: None,
            prev_rect,
        }
    }

    /// Creates a rectangle spring with an optional fixed-point `Q16` opacity channel (`0..=Q16_ONE`).
    pub fn with_alpha(
        from: Rect,
        to: Rect,
        from_alpha_q16: i32,
        to_alpha_q16: i32,
        omega_q16: i32,
        reduced_motion: bool,
    ) -> Self {
        let mut sr = Self::new(from, to, omega_q16, reduced_motion);
        let from_a = (clamp_q16(from_alpha_q16) + 128) >> 8;
        let to_a = (clamp_q16(to_alpha_q16) + 128) >> 8;
        let mut alpha = Spring1D::with_omega(from_a, omega_q16);
        alpha.set_target(to_a, reduced_motion);
        sr.alpha = Some(alpha);
        sr
    }

    /// Retargets the spring smoothly toward `to` while preserving current position and velocity.
    pub fn retarget(&mut self, to: Rect, reduced_motion: bool) {
        self.x.set_target(to.x, reduced_motion);
        self.y.set_target(to.y, reduced_motion);
        self.w.set_target(to.w as i32, reduced_motion);
        self.h.set_target(to.h as i32, reduced_motion);
        if reduced_motion {
            if let Some(ref mut a) = self.alpha {
                let target = a.target();
                a.set_target(target, true);
            }
            self.prev_rect = to;
        }
    }

    /// Immediately snaps all axes (and optional alpha) to their target values.
    pub fn settle(&mut self) {
        let target = self.target_rect();
        self.retarget(target, true);
    }

    /// Returns `true` while any axis or opacity channel is still converging.
    pub const fn is_active(&self) -> bool {
        let alpha_active = match self.alpha {
            Some(a) => a.is_active(),
            None => false,
        };
        self.x.is_active()
            || self.y.is_active()
            || self.w.is_active()
            || self.h.is_active()
            || alpha_active
    }

    /// Returns the current interpolated rectangle.
    pub const fn current_rect(&self) -> Rect {
        let w = self.w.value();
        let h = self.h.value();
        Rect::new(
            self.x.value(),
            self.y.value(),
            if w < 1 { 1 } else { w as u32 },
            if h < 1 { 1 } else { h as u32 },
        )
    }

    /// Returns the final logical target rectangle.
    pub const fn target_rect(&self) -> Rect {
        let w = self.w.target();
        let h = self.h.target();
        Rect::new(
            self.x.target(),
            self.y.target(),
            if w < 1 { 1 } else { w as u32 },
            if h < 1 { 1 } else { h as u32 },
        )
    }

    /// Returns the rectangle from immediately prior to the most recent [`Self::step`].
    pub const fn prev_rect(&self) -> Rect {
        self.prev_rect
    }

    /// Returns the current fixed-point `Q16` alpha (`0..=Q16_ONE`, `Q16_ONE` when unset).
    pub const fn alpha_q16(&self) -> i32 {
        match self.alpha {
            Some(a) => {
                let raw = a.value_q16() >> 8;
                if raw < 0 {
                    0
                } else if raw > Q16_ONE as i64 {
                    Q16_ONE
                } else {
                    raw as i32
                }
            }
            None => Q16_ONE,
        }
    }

    /// Advances the spring by `dt_ms` milliseconds, returning `Some((prev_rect, curr_rect))`
    /// whenever state progressed (including the final settle frame).
    pub fn step(&mut self, dt_ms: u32) -> Option<(Rect, Rect)> {
        if !self.is_active() || dt_ms == 0 {
            return None;
        }
        let prev = self.current_rect();
        let ticks = u64::from(dt_ms);
        let mut progressed = self.x.step(ticks);
        progressed |= self.y.step(ticks);
        progressed |= self.w.step(ticks);
        progressed |= self.h.step(ticks);
        if let Some(ref mut a) = self.alpha {
            progressed |= a.step(ticks);
        }
        if !progressed {
            return None;
        }
        let curr = self.current_rect();
        self.prev_rect = prev;
        Some((prev, curr))
    }
}

/// Shell popover participating in subtle `12dp -> 0dp` vertical spring slides.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PopoverSpringKind {
    QuickSettings,
    NotificationCenter,
}

/// Target entity bound to an active [`SpringRect`] animation slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpringTarget {
    /// Window opening transition (`scale 0.94 -> 1.0` around final bounds).
    WindowOpen(WindowId),
    /// Window geometry transition (Maximize / Restore / Snap / Auto-Tile).
    WindowGeometry(WindowId),
    /// Window minimizing smoothly toward its Dock tile.
    WindowMinimize { id: WindowId, flags: u8 },
    /// Window restoring smoothly from its Dock tile to logical bounds.
    WindowRestore(WindowId),
    /// Popover vertical slide (`12dp -> 0dp`) for Quick Settings or Notification Center.
    Popover(PopoverSpringKind),
}

impl SpringTarget {
    const fn window_id(self) -> Option<WindowId> {
        match self {
            Self::WindowOpen(id)
            | Self::WindowGeometry(id)
            | Self::WindowMinimize { id, .. }
            | Self::WindowRestore(id) => Some(id),
            Self::Popover(_) => None,
        }
    }

    const fn same_entity(self, other: Self) -> bool {
        match (self, other) {
            (Self::Popover(a), Self::Popover(b)) => a as u8 == b as u8,
            _ => match (self.window_id(), other.window_id()) {
                (Some(a), Some(b)) => a == b,
                _ => false,
            },
        }
    }
}

/// One bounded slot inside [`SpringAnimState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActiveSpring {
    pub target: SpringTarget,
    pub spring: SpringRect,
}

/// Fixed-capacity (`MAX_SPRING_ANIMS = 8`), zero-allocation compositor spring animation table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpringAnimState {
    slots: [Option<ActiveSpring>; MAX_SPRING_ANIMS],
    active_count: u8,
}

impl Default for SpringAnimState {
    fn default() -> Self {
        Self::new()
    }
}

impl SpringAnimState {
    /// Creates an empty idle spring table.
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_SPRING_ANIMS],
            active_count: 0,
        }
    }

    /// Returns `true` when at least one [`SpringRect`] animation is still converging.
    pub const fn has_active(&self) -> bool {
        self.active_count > 0
    }

    /// Returns the number of currently active spring slots (`0..=MAX_SPRING_ANIMS`).
    pub const fn active_count(&self) -> usize {
        self.active_count as usize
    }

    fn find_window(&self, id: WindowId) -> Option<&ActiveSpring> {
        let mut i = 0;
        while i < MAX_SPRING_ANIMS {
            if let Some(ref entry) = self.slots[i]
                && entry.target.window_id() == Some(id)
            {
                return Some(entry);
            }
            i += 1;
        }
        None
    }

    fn find_popover(&self, kind: PopoverSpringKind) -> Option<&ActiveSpring> {
        let mut i = 0;
        while i < MAX_SPRING_ANIMS {
            if let Some(ref entry) = self.slots[i]
                && entry.target == SpringTarget::Popover(kind)
            {
                return Some(entry);
            }
            i += 1;
        }
        None
    }

    fn remove_matching(&mut self, target: SpringTarget) -> Option<ActiveSpring> {
        for slot in &mut self.slots {
            if slot.is_some_and(|e| e.target.same_entity(target)) {
                self.active_count = self.active_count.saturating_sub(1);
                return slot.take();
            }
        }
        None
    }

    fn upsert(&mut self, target: SpringTarget, spring: SpringRect) -> Option<ActiveSpring> {
        if !spring.is_active() {
            return self.remove_matching(target);
        }
        for slot in &mut self.slots {
            if slot.is_some_and(|e| e.target.same_entity(target)) {
                *slot = Some(ActiveSpring { target, spring });
                return None;
            }
        }
        for slot in &mut self.slots {
            if slot.is_none() {
                *slot = Some(ActiveSpring { target, spring });
                self.active_count = self.active_count.saturating_add(1);
                return None;
            }
        }
        // Bounded capacity: settle and evict slot 0, shifting remaining slots forward.
        let evicted = self.slots[0].take();
        for idx in 1..MAX_SPRING_ANIMS {
            self.slots[idx - 1] = self.slots[idx].take();
        }
        self.slots[MAX_SPRING_ANIMS - 1] = Some(ActiveSpring { target, spring });
        evicted
    }
}

impl Desktop {
    /// Returns `true` when any bounded window or popover [`SpringRect`] animation is active.
    pub const fn has_active_spring_animations(&self) -> bool {
        self.springs.has_active()
    }

    /// Returns the number of currently active compositor [`SpringRect`] animations (`0..=8`).
    pub const fn active_spring_count(&self) -> usize {
        self.springs.active_count()
    }

    /// Returns the current visual rectangle for window `id` (the interpolated [`SpringRect`]
    /// while animating, or the exact logical `window.bounds` once settled).
    pub fn window_visual_bounds(&self, id: WindowId) -> Option<Rect> {
        if let Some(entry) = self.springs.find_window(id) {
            return Some(entry.spring.current_rect());
        }
        self.window(id).map(|w| w.bounds)
    }

    /// Returns the current fixed-point `Q16` opacity (`0..=Q16_ONE`) for window `id`.
    pub fn window_visual_alpha_q16(&self, id: WindowId) -> i32 {
        self.springs
            .find_window(id)
            .map_or(Q16_ONE, |e| e.spring.alpha_q16())
    }

    pub(super) fn window_render_bounds(&self, win: &Window) -> Rect {
        self.springs
            .find_window(win.id)
            .map_or(win.bounds, |e| e.spring.current_rect())
    }

    pub(super) fn is_window_minimizing_anim(&self, id: WindowId) -> bool {
        self.springs
            .find_window(id)
            .is_some_and(|e| matches!(e.target, SpringTarget::WindowMinimize { .. }))
    }

    pub(super) fn popover_spring_dy(&self, kind: PopoverSpringKind) -> i32 {
        self.springs.find_popover(kind).map_or(0, |e| {
            e.spring
                .current_rect()
                .y
                .saturating_sub(e.spring.target_rect().y)
        })
    }

    fn spring_elevation(&self, target: SpringTarget) -> ShadowElevation {
        match target {
            SpringTarget::Popover(_) => ShadowElevation::Floating,
            SpringTarget::WindowMinimize { flags, .. } => {
                if (flags & WIN_FLAG_OVERLAY) != 0 {
                    ShadowElevation::Floating
                } else {
                    ShadowElevation::ActiveWindow
                }
            }
            SpringTarget::WindowOpen(id)
            | SpringTarget::WindowGeometry(id)
            | SpringTarget::WindowRestore(id) => {
                let flags = self.window(id).map_or(0, |w| w.flags);
                if (flags & WIN_FLAG_OVERLAY) != 0 {
                    ShadowElevation::Floating
                } else {
                    ShadowElevation::ActiveWindow
                }
            }
        }
    }

    fn dock_target_rect_for_window(&self, id: WindowId) -> Rect {
        let s = self.chrome_scale_pct();
        let fallback_w = dp(48, s).max(32);
        let fallback_h = dp(36, s).max(24);
        let tile = self
            .window(id)
            .and_then(|w| pinned_index_for_window(&w.title))
            .and_then(|idx| self.dock_launcher_rect(idx))
            .or_else(|| {
                unpinned_tile_rects(self)
                    .into_iter()
                    .find(|&(wid, _)| wid == id)
                    .map(|(_, r)| r)
            })
            .or_else(|| {
                self.dock_rect().map(|d| {
                    Rect::new(
                        d.x + (d.w.saturating_sub(fallback_w) / 2) as i32,
                        d.y + (d.h.saturating_sub(fallback_h) / 2) as i32,
                        fallback_w,
                        fallback_h,
                    )
                })
            });
        tile.unwrap_or_else(|| {
            Rect::new(
                (self.width().saturating_sub(fallback_w) / 2) as i32,
                self.height().saturating_sub(fallback_h + 8) as i32,
                fallback_w,
                fallback_h,
            )
        })
    }

    fn mark_evicted_dirty(&mut self, evicted: Option<ActiveSpring>) {
        if let Some(ev) = evicted {
            let union = ev.spring.current_rect().union(ev.spring.target_rect());
            let elev = self.spring_elevation(ev.target);
            self.mark_shadowed_dirty(union, elev);
        }
    }

    pub(super) fn on_window_opened_anim(&mut self, id: WindowId, bounds: Rect, flags: u8) {
        let target = self.window(id).map_or(bounds, |w| w.bounds);
        if self.full_renders > 0
            && !self.m92.reduced_motion
            && (flags & WIN_FLAG_FULLSCREEN) == 0
            && target.w >= 32
            && target.h >= 32
        {
            let from = scale_rect_centered(target, 94, 100);
            let spring = SpringRect::with_alpha(
                from,
                target,
                (Q16_ONE * 3) / 4,
                Q16_ONE,
                SPRING_OMEGA_OPEN_Q16,
                false,
            );
            let evicted = self.springs.upsert(SpringTarget::WindowOpen(id), spring);
            self.mark_evicted_dirty(evicted);
            self.mark_window_dirty(from.union(target), flags);
        } else {
            self.mark_window_dirty(target, flags);
        }
    }

    pub(super) fn on_window_geom_anim(
        &mut self,
        id: WindowId,
        old_bounds: Rect,
        new_bounds: Rect,
        flags: u8,
    ) {
        if self.full_renders > 0
            && !self.m92.reduced_motion
            && (flags & WIN_FLAG_FULLSCREEN) == 0
            && old_bounds != new_bounds
        {
            let mut updated = false;
            let mut curr = old_bounds;
            for slot in &mut self.springs.slots {
                if let Some(entry) = slot.as_mut()
                    && entry.target.window_id() == Some(id)
                {
                    entry.target = SpringTarget::WindowGeometry(id);
                    entry.spring.retarget(new_bounds, false);
                    curr = entry.spring.current_rect();
                    updated = true;
                    break;
                }
            }
            if !updated {
                let spring = SpringRect::new(old_bounds, new_bounds, SPRING_OMEGA_GEOM_Q16, false);
                curr = spring.current_rect();
                let evicted = self
                    .springs
                    .upsert(SpringTarget::WindowGeometry(id), spring);
                self.mark_evicted_dirty(evicted);
            }
            self.mark_window_dirty(old_bounds.union(curr), flags);
        } else {
            let prev = self
                .springs
                .remove_matching(SpringTarget::WindowGeometry(id))
                .map(|e| e.spring.current_rect());
            if let Some(p) = prev {
                self.mark_window_dirty(p, flags);
            }
            self.mark_window_dirty(old_bounds, flags);
            self.mark_window_dirty(new_bounds, flags);
        }
    }

    pub(super) fn on_window_minimized_anim(&mut self, id: WindowId, old_bounds: Rect, flags: u8) {
        if self.full_renders > 0 && !self.m92.reduced_motion && (flags & WIN_FLAG_FULLSCREEN) == 0 {
            let from = self
                .springs
                .find_window(id)
                .map_or(old_bounds, |e| e.spring.current_rect());
            let dock_rect = self.dock_target_rect_for_window(id);
            let spring = SpringRect::with_alpha(
                from,
                dock_rect,
                Q16_ONE,
                Q16_ONE / 4,
                SPRING_OMEGA_GEOM_Q16,
                false,
            );
            let curr = spring.current_rect();
            let evicted = self
                .springs
                .upsert(SpringTarget::WindowMinimize { id, flags }, spring);
            self.mark_evicted_dirty(evicted);
            self.mark_window_dirty(old_bounds.union(curr), flags);
        } else {
            if let Some(prev) = self
                .springs
                .remove_matching(SpringTarget::WindowMinimize { id, flags })
            {
                self.mark_window_dirty(prev.spring.current_rect(), flags);
            }
            self.mark_window_dirty(old_bounds, flags);
        }
    }

    pub(super) fn on_window_activated_anim(
        &mut self,
        id: WindowId,
        was_hidden: bool,
        bounds: Rect,
        flags: u8,
    ) {
        if was_hidden
            && self.full_renders > 0
            && !self.m92.reduced_motion
            && (flags & WIN_FLAG_FULLSCREEN) == 0
        {
            let from = self.springs.find_window(id).map_or_else(
                || self.dock_target_rect_for_window(id),
                |e| e.spring.current_rect(),
            );
            let spring = SpringRect::with_alpha(
                from,
                bounds,
                Q16_ONE / 2,
                Q16_ONE,
                SPRING_OMEGA_GEOM_Q16,
                false,
            );
            let curr = spring.current_rect();
            let evicted = self.springs.upsert(SpringTarget::WindowRestore(id), spring);
            self.mark_evicted_dirty(evicted);
            self.mark_window_dirty(from.union(curr), flags);
        } else {
            if let Some(prev) = self
                .springs
                .remove_matching(SpringTarget::WindowRestore(id))
            {
                self.mark_window_dirty(prev.spring.current_rect(), flags);
            }
            self.mark_window_dirty(bounds, flags);
        }
    }

    pub(super) fn on_window_deactivated_anim(&mut self, id: WindowId, bounds: Rect, flags: u8) {
        if let Some(entry) = self.springs.find_window(id) {
            let vis = entry.spring.current_rect();
            if matches!(entry.target, SpringTarget::WindowOpen(_)) {
                let _ = self.springs.remove_matching(SpringTarget::WindowOpen(id));
            }
            self.mark_window_dirty(vis.union(bounds), flags);
        } else {
            self.mark_window_dirty(bounds, flags);
        }
    }

    pub(super) fn on_window_direct_geom(
        &mut self,
        id: WindowId,
        old_bounds: Rect,
        new_bounds: Rect,
        flags: u8,
    ) {
        if let Some(prev) = self
            .springs
            .remove_matching(SpringTarget::WindowGeometry(id))
        {
            self.mark_window_dirty(prev.spring.current_rect(), flags);
        }
        self.mark_window_dirty(old_bounds, flags);
        self.mark_window_dirty(new_bounds, flags);
    }

    pub(super) fn on_window_closed_cleanup(&mut self, id: WindowId, bounds: Rect, flags: u8) {
        if let Some(prev) = self
            .springs
            .remove_matching(SpringTarget::WindowGeometry(id))
        {
            self.mark_window_dirty(prev.spring.current_rect(), flags);
        }
        self.clear_hung_app_for_window(id);
        self.mark_window_dirty(bounds, flags);
    }

    /// Starts a `12dp -> 0dp` vertical spring slide for Quick Settings or Notification Center,
    /// returning `(start_rect, target_rect)` when the popover has a computed layout.
    pub(super) fn start_popover_spring(&mut self, kind: PopoverSpringKind) -> Option<(Rect, Rect)> {
        let target_rect = match kind {
            PopoverSpringKind::QuickSettings => self.control_center_rect()?,
            PopoverSpringKind::NotificationCenter => self.calendar_popup_rect()?,
        };
        if self.full_renders == 0 || self.m92.reduced_motion {
            let _ = self.springs.remove_matching(SpringTarget::Popover(kind));
            return Some((target_rect, target_rect));
        }
        let s = self.chrome_scale_pct();
        let travel = dp(POPOVER_SLIDE_DP, s) as i32;
        let start_y = if self.shell_config.layout_mode == ShellLayoutMode::FloatingDock {
            target_rect.y.saturating_sub(travel)
        } else {
            target_rect.y.saturating_add(travel)
        };
        let from_rect = Rect::new(target_rect.x, start_y, target_rect.w, target_rect.h);
        let spring = SpringRect::with_alpha(
            from_rect,
            target_rect,
            (Q16_ONE * 3) / 4,
            Q16_ONE,
            SPRING_OMEGA_POPOVER_Q16,
            false,
        );
        let evicted = self.springs.upsert(SpringTarget::Popover(kind), spring);
        self.mark_evicted_dirty(evicted);
        Some((from_rect, target_rect))
    }

    pub(super) fn cancel_popover_spring(&mut self, kind: PopoverSpringKind) -> Option<Rect> {
        self.springs
            .remove_matching(SpringTarget::Popover(kind))
            .map(|e| e.spring.current_rect())
    }

    /// Immediately settles all active spring animations (e.g., when enabling `reduced_motion`
    /// or switching workspaces), marking each dirty via `mark_shadowed_dirty`.
    pub(super) fn settle_all_spring_animations(&mut self) {
        let mut settled: [(Option<Rect>, ShadowElevation); MAX_SPRING_ANIMS] =
            [(None, ShadowElevation::Window); MAX_SPRING_ANIMS];
        let mut count = 0usize;
        for slot in &mut self.springs.slots {
            if let Some(entry) = slot.take() {
                let elev = match entry.target {
                    SpringTarget::Popover(_) => ShadowElevation::Floating,
                    SpringTarget::WindowMinimize { flags, .. }
                        if (flags & WIN_FLAG_OVERLAY) != 0 =>
                    {
                        ShadowElevation::Floating
                    }
                    _ => ShadowElevation::ActiveWindow,
                };
                let union = entry
                    .spring
                    .current_rect()
                    .union(entry.spring.target_rect());
                settled[count] = (Some(union), elev);
                count += 1;
            }
        }
        self.springs.active_count = 0;
        for &(rect_opt, elev) in &settled[..count] {
            if let Some(r) = rect_opt {
                self.mark_shadowed_dirty(r, elev);
            }
        }
    }

    /// Advances all active [`SpringRect`] animations by `dt_ms` milliseconds using strict
    /// dirty-rect-union (`prev_shadowed ∪ curr_shadowed`) invalidation — NEVER `mark_full_dirty`.
    pub(super) fn tick_spring_animations(&mut self, dt_ms: u32) -> bool {
        if !self.springs.has_active() {
            return false;
        }
        let step_ms = dt_ms.max(1);
        let mut dirty_marks: [(Option<Rect>, ShadowElevation); MAX_SPRING_ANIMS] =
            [(None, ShadowElevation::Window); MAX_SPRING_ANIMS];
        let mut dirty_len = 0usize;
        let mut progressed = false;

        for idx in 0..MAX_SPRING_ANIMS {
            let Some(mut entry) = self.springs.slots[idx] else {
                continue;
            };
            // Prune animations whose target window or popover disappeared or left the workspace.
            let stale = match entry.target {
                SpringTarget::WindowOpen(id)
                | SpringTarget::WindowGeometry(id)
                | SpringTarget::WindowRestore(id) => self
                    .windows
                    .iter()
                    .find(|w| w.id == id)
                    .is_none_or(|w| !w.visible || w.workspace != self.active_workspace),
                SpringTarget::WindowMinimize { id, .. } => self
                    .windows
                    .iter()
                    .find(|w| w.id == id)
                    .is_none_or(|w| w.visible || w.workspace != self.active_workspace),
                SpringTarget::Popover(PopoverSpringKind::QuickSettings) => {
                    self.m92.active_overlay != super::ShellOverlayKind::ControlCenter
                }
                SpringTarget::Popover(PopoverSpringKind::NotificationCenter) => {
                    self.tray_popup != Some(super::TrayPopup::Calendar)
                }
            };
            let elev = self.spring_elevation(entry.target);
            if stale {
                dirty_marks[dirty_len] = (Some(entry.spring.current_rect()), elev);
                dirty_len += 1;
                self.springs.slots[idx] = None;
                self.springs.active_count = self.springs.active_count.saturating_sub(1);
                progressed = true;
                continue;
            }

            if let Some((prev, curr)) = entry.spring.step(step_ms) {
                dirty_marks[dirty_len] = (Some(prev.union(curr)), elev);
                dirty_len += 1;
                progressed = true;
            }

            if entry.spring.is_active() {
                self.springs.slots[idx] = Some(entry);
            } else {
                self.springs.slots[idx] = None;
                self.springs.active_count = self.springs.active_count.saturating_sub(1);
            }
        }

        for &(rect_opt, elev) in &dirty_marks[..dirty_len] {
            if let Some(r) = rect_opt {
                self.mark_shadowed_dirty(r, elev);
            }
        }
        progressed
    }
}
