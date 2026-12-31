// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` compositor service state machine and Ring-3 IPC event loop.

mod a11y_display;
mod hidpi;
mod lifecycle;
mod scene_v5;
mod trusted;

pub use lifecycle::InputBackoffState;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_ui::compositor::hidpi::{
    scale_rect, scale_semantic_tree, scale_u32, unscale_i32, unscale_rect, unscale_semantic_tree,
    unscale_u32,
};
use rustic_ui::{
    ABS_MAX, ABS_X, ABS_Y, ActionEvent, Color, DEFAULT_MONO_FONT_PX, DEFAULT_UI_FONT_PX, Desktop,
    DesktopOutcome, EV_ABS, EV_REL, EV_SYN, FontFamily, InputEvent, InputOrigin, Keymap, NodeId,
    PixelFormat, REL_X, REL_Y, Rect, SemanticTree, ShellConfig, Surface, UiError, WindowId,
    decode_evdev, scaled_px_size,
};

use crate::wire::{
    MAX_TITLE_BYTES, PresentRectArgs, Reply, Request, SceneCmd, UI_STATUS_BOUNDS, UI_STATUS_DENIED,
    UI_STATUS_FULL, UI_STATUS_INVALID, UI_STATUS_NO_VMO, UI_STATUS_NOT_FOUND,
    UI_STATUS_OUT_OF_BOUNDS, UI_STATUS_UNAUTHORIZED, UI_STATUS_UNSUPPORTED, decode_action_payload,
    decode_scene, encode_action_payload, encode_windows, pack_event_origin_flags,
    reply_present_rect, validate_vmo_range,
};

/// Maximum queued semantic action events retained per open window.
pub const MAX_EVENTS_PER_WINDOW: usize = 32;
/// Maximum recently closed windows whose pending close event is retained for graceful app exit.
pub const MAX_CLOSED_EVENT_WINDOWS: usize = 16;
/// Maximum queued taskbar launcher app requests retained until polled by `supervisor`.
pub const MAX_LAUNCH_QUEUE: usize = 16;
/// Maximum composited desktop width (supports up to 4K UHD `3840x2160` displays).
pub const MAX_DESKTOP_WIDTH: u32 = 3840;
/// Maximum composited desktop height (supports up to 4K UHD `3840x2160` displays).
pub const MAX_DESKTOP_HEIGHT: u32 = 2160;

/// Output framebuffer sink for composited dirty rectangles.
///
/// Backed by the real exclusive UEFI GOP [`rustic_sdk::hw::Framebuffer`] on guest targets
/// (or [`HeadlessSink`] when no GOP framebuffer is exposed) and mocked in host unit tests.
pub trait BlitSink {
    fn is_gop(&self) -> bool;
    fn is_gpu_accel(&self) -> bool {
        false
    }
    fn is_virgl(&self) -> bool {
        false
    }
    fn vsync_hz(&self) -> u32 {
        60
    }
    fn set_display_mode(&mut self, _width: u32, _height: u32) -> Result<(u32, u32), u64> {
        Err(UI_STATUS_UNSUPPORTED)
    }
    fn bpp(&self) -> u8;
    fn pitch(&self) -> u32;
    fn fb_width(&self) -> u32;
    fn fb_height(&self) -> u32;
    fn pixel_format(&self) -> PixelFormat;
    fn write_row_u32(&mut self, byte_offset: usize, pixels: &[u32]);
    fn write_row_bytes(&mut self, byte_offset: usize, bytes: &[u8]);
    /// Drains write-combining framebuffer buffers once after all dirty rects in a frame are written.
    fn flush_frame(&mut self) {}
    /// Optional 2D hardware-accelerated present path (e.g. `virtio-gpu-drv`).
    /// Returns `Some(true)` if the dirty rectangle was presented via GPU 2D acceleration,
    /// `Some(false)` if rejected, or `None` to fall back to row-wise linear framebuffer blitting.
    fn present_rect(&mut self, _rect: Rect, _surface: &Surface) -> Option<bool> {
        None
    }
    /// Adjusts hardware/OLED output luminance scaling (`15..=100%`, default `100%`).
    fn set_brightness_pct(&mut self, _pct: u8) {}
    fn shutdown(&mut self) {}
}

/// Offscreen software-only sink used when no UEFI GOP framebuffer is present.
#[derive(Clone, Copy, Debug, Default)]
pub struct HeadlessSink;

impl BlitSink for HeadlessSink {
    fn is_gop(&self) -> bool {
        false
    }

    fn bpp(&self) -> u8 {
        32
    }

    fn pitch(&self) -> u32 {
        0
    }

    fn fb_width(&self) -> u32 {
        0
    }

    fn fb_height(&self) -> u32 {
        0
    }

    fn pixel_format(&self) -> PixelFormat {
        PixelFormat::BGRX32
    }

    fn write_row_u32(&mut self, _byte_offset: usize, _pixels: &[u32]) {}

    fn write_row_bytes(&mut self, _byte_offset: usize, _bytes: &[u8]) {}
}

struct QueuedEvent {
    event: ActionEvent,
    origin: InputOrigin,
    admin_synthetic: bool,
}

/// Pure `#![no_std]` multi-window compositor service owning [`Desktop`], per-window
/// FIFO action event queues, and GOP dirty-rect blitting.
pub struct CompositorService<S: BlitSink> {
    desktop: Desktop,
    sink: S,
    blits: u64,
    zero_copy_presents: u64,
    input_devices: u64,
    events_received: u64,
    clock_ms: u64,
    events: BTreeMap<WindowId, VecDeque<QueuedEvent>>,
    window_owners: BTreeMap<WindowId, u64>,
    window_flags: BTreeMap<WindowId, u8>,
    /// Focus each app declared in its last scene, to tell a real focus request from an
    /// app repeating its default on every redraw.
    declared_focus: BTreeMap<WindowId, Option<NodeId>>,
    last_active_window: Option<WindowId>,
    closed_events: BTreeMap<WindowId, (u64, VecDeque<QueuedEvent>)>,
    launch_queue: VecDeque<String>,
    abs_x: u16,
    abs_y: u16,
    abs_pending: bool,
    rel_dx: i32,
    rel_dy: i32,
    row_u32: Vec<u32>,
    row_bytes: Vec<u8>,
    scene_v5: scene_v5::SceneV5State,
    shell_cfg_packed: u64,
    brightness_pct: u8,
}

impl<S: BlitSink> CompositorService<S> {
    /// Creates a 1x compositor service of `width x height` pixels and renders the initial desktop frame.
    pub fn new(width: u32, height: u32, sink: S) -> Self {
        Self::new_hidpi(width, height, 1, sink)
    }

    /// Creates a native HiDPI compositor service with physical resolution `phys_w x phys_h`
    /// and integer `display_scale` (`1..=2`, exposing logical `phys / display_scale` over IPC).
    pub fn new_hidpi(phys_w: u32, phys_h: u32, display_scale: u8, sink: S) -> Self {
        let mut service = Self {
            desktop: Desktop::new_hidpi(phys_w, phys_h, display_scale),
            sink,
            blits: 0,
            zero_copy_presents: 0,
            input_devices: 0,
            events_received: 0,
            clock_ms: 0,
            events: BTreeMap::new(),
            window_owners: BTreeMap::new(),
            window_flags: BTreeMap::new(),
            declared_focus: BTreeMap::new(),
            last_active_window: None,
            closed_events: BTreeMap::new(),
            launch_queue: VecDeque::new(),
            abs_x: 0,
            abs_y: 0,
            abs_pending: false,
            rel_dx: 0,
            rel_dy: 0,
            row_u32: Vec::new(),
            row_bytes: Vec::new(),
            scene_v5: scene_v5::SceneV5State::new(),
            shell_cfg_packed: ShellConfig::default().pack_u64(),
            brightness_pct: 100,
        };
        service.render_and_blit();
        service
    }

    /// Sets the number of VirtIO input devices reported by `virtio-input-drv`.
    pub fn set_input_devices(&mut self, count: u64) {
        self.input_devices = count;
    }

    /// Feeds one normalized [`InputEvent`] into [`Desktop::handle_input`] and enqueues emitted
    /// semantic/close events without immediately blitting, allowing hardware input bursts to
    /// coalesce into a single dirty-rect blit pass.
    fn handle_input_event_deferred_with_origin(&mut self, event: InputEvent, origin: InputOrigin) {
        let outcomes = self.desktop.handle_input_with_origin(event, origin);
        self.sync_active_window_focus_events(origin);
        for outcome in outcomes {
            match outcome {
                DesktopOutcome::Action(mut ev) => {
                    hidpi::unscale_action_event(&mut ev, self.desktop.display_scale());
                    let queued = QueuedEvent {
                        event: ev,
                        origin,
                        admin_synthetic: false,
                    };
                    let win_id = queued.event.window_id;
                    if self.desktop.window(win_id).is_some() {
                        let q = self.events.entry(win_id).or_default();
                        if q.len() >= MAX_EVENTS_PER_WINDOW {
                            let _ = q.pop_front();
                        }
                        q.push_back(queued);
                    } else {
                        let owner_pid = self
                            .window_owners
                            .remove(&win_id)
                            .or_else(|| self.closed_events.get(&win_id).map(|(pid, _)| *pid))
                            .unwrap_or(0);
                        self.record_closed_event(win_id, owner_pid, queued);
                    }
                }
                DesktopOutcome::WindowClosed(win_id) => {
                    self.events.remove(&win_id);
                    self.window_flags.remove(&win_id);
                    self.declared_focus.remove(&win_id);
                    if !self.closed_events.contains_key(&win_id) {
                        let owner_pid = self.window_owners.remove(&win_id).unwrap_or(0);
                        self.record_closed_event(
                            win_id,
                            owner_pid,
                            QueuedEvent {
                                event: ActionEvent {
                                    window_id: win_id,
                                    node_id: 0,
                                    action: String::from("close"),
                                    arg: String::new(),
                                },
                                origin,
                                admin_synthetic: false,
                            },
                        );
                    } else {
                        self.window_owners.remove(&win_id);
                    }
                }
                DesktopOutcome::LaunchRequested(app) => {
                    if self.launch_queue.len() >= MAX_LAUNCH_QUEUE {
                        let _ = self.launch_queue.pop_front();
                    }
                    self.launch_queue.push_back(app);
                }
                DesktopOutcome::WindowResized { id, .. } => {
                    self.push_window_resize_event(id);
                }
                DesktopOutcome::WindowMoved { .. } | DesktopOutcome::WindowActivated(_) => {}
            }
        }
    }

    fn handle_input_event_deferred(&mut self, event: InputEvent) {
        self.handle_input_event_deferred_with_origin(event, InputOrigin::Hardware);
    }

    /// Feeds one normalized hardware [`InputEvent`] into [`Desktop::handle_input`], enqueues
    /// emitted semantic/close events, and blits dirty regions to the output sink.
    pub fn handle_input_event(&mut self, event: InputEvent) {
        self.handle_input_event_with_origin(event, InputOrigin::Hardware);
    }

    /// Feeds one normalized [`InputEvent`] tagged with explicit [`InputOrigin`] provenance.
    pub fn handle_input_event_with_origin(&mut self, event: InputEvent, origin: InputOrigin) {
        self.handle_input_event_deferred_with_origin(event, origin);
        self.render_and_blit();
    }

    /// Processes one raw Linux evdev `(ev_type, code, value)` packet without immediate blit,
    /// coalescing `EV_REL` (`REL_X`/`REL_Y`) motion bursts into a single diagonal move.
    pub fn handle_raw_evdev_deferred(&mut self, ev_type: u16, code: u16, value: u32) {
        self.events_received = self.events_received.saturating_add(1);
        if ev_type == EV_REL && (code == REL_X || code == REL_Y) {
            self.flush_pending_abs();
            if code == REL_X {
                self.rel_dx = self.rel_dx.saturating_add(value as i32);
            } else {
                self.rel_dy = self.rel_dy.saturating_add(value as i32);
            }
            return;
        }
        if ev_type == EV_ABS {
            self.flush_pending_rel();
            if code == ABS_X {
                self.abs_x = value.min(u32::from(ABS_MAX)) as u16;
                self.abs_pending = true;
            } else if code == ABS_Y {
                self.abs_y = value.min(u32::from(ABS_MAX)) as u16;
                self.abs_pending = true;
            }
            return;
        }
        if ev_type == EV_SYN {
            self.flush_pending_abs();
            return;
        }
        self.flush_pending_abs();
        self.flush_pending_rel();
        if let Some(ev) = decode_evdev(ev_type, code, value) {
            self.handle_input_event_deferred(ev);
        }
    }

    /// Processes one raw Linux evdev `(ev_type, code, value)` packet from `virtio-input-drv`,
    /// batching `ABS_X` + `ABS_Y` across `EV_SYN` into single diagonal pointer moves.
    pub fn handle_raw_evdev(&mut self, ev_type: u16, code: u16, value: u32) {
        self.handle_raw_evdev_deferred(ev_type, code, value);
        self.flush_pending_rel();
        self.render_and_blit();
    }

    fn record_closed_event(&mut self, win_id: WindowId, owner_pid: u64, ev: QueuedEvent) {
        if !self.closed_events.contains_key(&win_id)
            && self.closed_events.len() >= MAX_CLOSED_EVENT_WINDOWS
        {
            let oldest_id = self.closed_events.keys().next().copied();
            if let Some(oldest_id) = oldest_id {
                self.closed_events.remove(&oldest_id);
            }
        }
        let entry = self
            .closed_events
            .entry(win_id)
            .or_insert_with(|| (owner_pid, VecDeque::new()));
        if entry.1.len() < MAX_EVENTS_PER_WINDOW {
            entry.1.push_back(ev);
        }
    }

    /// Borrows the underlying [`Desktop`] (primarily for host unit tests).
    pub fn desktop(&self) -> &Desktop {
        &self.desktop
    }

    /// Borrows the output [`BlitSink`] (primarily for host unit tests).
    pub fn sink(&self) -> &S {
        &self.sink
    }

    /// Returns the window creation flags recorded for `window_id` (or `0` when absent).
    pub fn window_flags(&self, window_id: WindowId) -> u8 {
        self.window_flags.get(&window_id).copied().unwrap_or(0)
    }

    /// Active display luminance scaling percentage (`15..=100`, default `100`).
    pub const fn brightness_pct(&self) -> u8 {
        self.brightness_pct
    }

    /// Number of dirty-rect blit passes pushed to the hardware GOP or VirtIO-GPU framebuffer.
    pub fn blits(&self) -> u64 {
        self.blits
    }

    /// Returns the active packed M91 shell configuration bitfield (`bits 0..40`).
    pub const fn shell_config_packed(&self) -> u64 {
        self.shell_cfg_packed
    }

    /// Returns whether any shell overlay animation (e.g., Quick Access Drawer slide) is active.
    pub const fn has_active_animations(&self) -> bool {
        self.desktop.has_active_animations()
    }

    /// Advances active shell animations by `dt_ms` milliseconds, returning `true` when a frame
    /// repaint is needed.
    pub fn tick_animations(&mut self, dt_ms: u32) -> bool {
        self.desktop.tick_animations(dt_ms)
    }

    /// Gracefully shuts down any attached hardware display driver sink.
    pub fn shutdown_sink(&mut self) {
        self.sink.shutdown();
    }

    /// Renders pending desktop damage and blits dirty rects into the display sink when present.
    pub fn render_and_blit(&mut self) {
        self.flush_pending_rel();
        let (surface, dirty) = self.desktop.render();
        if dirty.is_empty() || !self.sink.is_gop() {
            return;
        }
        let fmt = self.sink.pixel_format();
        let bpp = usize::from(fmt.bytes_per_pixel);
        let pitch = self.sink.pitch() as usize;
        let fb_w = self.sink.fb_width();
        let fb_h = self.sink.fb_height();
        if bpp == 0 || pitch == 0 || fb_w == 0 || fb_h == 0 {
            return;
        }
        let fb_bounds = Rect::new(0, 0, fb_w, fb_h);
        let surf_bounds = surface.bounds();
        let surf_w = surface.width() as usize;
        let pixels = surface.pixels();

        let mut blitted_any = false;
        for &rect in dirty {
            let Some(vis) = rect
                .intersect(surf_bounds)
                .and_then(|r| r.intersect(fb_bounds))
            else {
                continue;
            };
            if let Some(presented) = self.sink.present_rect(vis, surface) {
                if presented {
                    blitted_any = true;
                }
                continue;
            }
            let cols = vis.w as usize;
            let x0 = vis.x as usize;

            if bpp == 4 {
                let is_native_bgrx =
                    fmt.red_shift == 16 && fmt.green_shift == 8 && fmt.blue_shift == 0;
                if is_native_bgrx {
                    for row in 0..(vis.h as usize) {
                        let y = vis.y as usize + row;
                        let src_start = y * surf_w + x0;
                        let Some(byte_off) = y
                            .checked_mul(pitch)
                            .and_then(|r| x0.checked_mul(4).and_then(|x| r.checked_add(x)))
                        else {
                            break;
                        };
                        self.sink
                            .write_row_u32(byte_off, &pixels[src_start..src_start + cols]);
                    }
                } else {
                    self.row_u32.clear();
                    self.row_u32.reserve(cols);
                    for row in 0..(vis.h as usize) {
                        let y = vis.y as usize + row;
                        let src_start = y * surf_w + x0;
                        self.row_u32.clear();
                        for &argb in &pixels[src_start..src_start + cols] {
                            self.row_u32.push(fmt.pack_u32(Color::from_argb_u32(argb)));
                        }
                        let Some(byte_off) = y
                            .checked_mul(pitch)
                            .and_then(|r| x0.checked_mul(4).and_then(|x| r.checked_add(x)))
                        else {
                            break;
                        };
                        self.sink.write_row_u32(byte_off, &self.row_u32);
                    }
                }
                blitted_any = true;
            } else if bpp == 3 {
                self.row_bytes.clear();
                self.row_bytes.reserve(cols * 3);
                for row in 0..(vis.h as usize) {
                    let y = vis.y as usize + row;
                    let src_start = y * surf_w + x0;
                    self.row_bytes.clear();
                    for &argb in &pixels[src_start..src_start + cols] {
                        let packed = fmt.pack_u32(Color::from_argb_u32(argb)).to_le_bytes();
                        self.row_bytes.extend_from_slice(&packed[..3]);
                    }
                    let Some(byte_off) = y
                        .checked_mul(pitch)
                        .and_then(|r| x0.checked_mul(3).and_then(|x| r.checked_add(x)))
                    else {
                        break;
                    };
                    self.sink.write_row_bytes(byte_off, &self.row_bytes);
                }
                blitted_any = true;
            }
        }

        if blitted_any {
            self.sink.flush_frame();
            self.blits = self.blits.saturating_add(1);
        }
    }

    /// Dispatches one decoded IPC [`Request`] (excluding `AttachVmo` and `Exit`)
    /// against this service and an optional attached shared VMO slice.
    pub fn dispatch(&mut self, request: Request, vmo: Option<&mut [u8]>) -> Reply {
        match request {
            Request::Info => {
                let ts = self.desktop.typography_stats();
                Reply::info_with_hidpi(
                    self.desktop.logical_width(),
                    self.desktop.logical_height(),
                    self.sink.bpp(),
                    self.desktop.display_scale(),
                    self.desktop.physical_width(),
                    self.desktop.physical_height(),
                    self.sink.is_gop(),
                    self.sink.is_gpu_accel(),
                    self.sink.is_virgl(),
                    self.sink.vsync_hz(),
                    ts.ttf_enabled,
                    ts.entries as u64,
                    ts.misses,
                    ts.hits,
                    self.desktop.list_windows().len() as u64,
                    self.blits,
                )
            }
            Request::OpenWindow {
                owner_pid,
                title_offset,
                title_len,
                bounds,
                flags,
            } => self.handle_open_window(owner_pid, title_offset, title_len, bounds, flags, vmo),
            Request::ActivateWindow { window_id } => {
                match self.desktop.activate_window(window_id) {
                    Ok(()) => {
                        self.sync_active_window_focus_events(InputOrigin::Synthetic);
                        self.render_and_blit();
                        Reply::ok()
                    }
                    Err(UiError::WindowNotFound) => Reply::error(UI_STATUS_NOT_FOUND),
                    Err(_) => Reply::error(UI_STATUS_INVALID),
                }
            }
            Request::CloseWindow {
                window_id,
                caller_pid,
                is_admin,
            } => {
                let Some(win) = self.desktop.window(window_id) else {
                    return Reply::error(UI_STATUS_NOT_FOUND);
                };
                if !is_admin && win.owner_pid != caller_pid {
                    return Reply::error(UI_STATUS_UNAUTHORIZED);
                }
                match self.desktop.close_window(window_id) {
                    Ok(()) => {
                        self.events.remove(&window_id);
                        self.closed_events.remove(&window_id);
                        self.window_owners.remove(&window_id);
                        self.window_flags.remove(&window_id);
                        self.declared_focus.remove(&window_id);
                        self.sync_active_window_focus_events(InputOrigin::Synthetic);
                        self.render_and_blit();
                        Reply::ok()
                    }
                    Err(UiError::WindowNotFound) => Reply::error(UI_STATUS_NOT_FOUND),
                    Err(_) => Reply::error(UI_STATUS_INVALID),
                }
            }
            Request::ListWindows {
                out_offset,
                out_cap,
            } => {
                let Some(buf) = vmo else {
                    return Reply::error(UI_STATUS_NO_VMO);
                };
                let (out_start, cap) = match validate_vmo_range(out_offset, out_cap, buf.len()) {
                    Ok(r) => r,
                    Err(status) => return Reply::error(status),
                };
                let ds = self.desktop.display_scale();
                let mut windows = self.desktop.list_windows();
                if ds > 1 {
                    for w in &mut windows {
                        w.bounds = unscale_rect(w.bounds, ds);
                    }
                }
                let encoded = match encode_windows(&windows) {
                    Ok(bytes) => bytes,
                    Err(status) => return Reply::error(status),
                };
                if encoded.len() > cap {
                    return Reply::error(UI_STATUS_BOUNDS);
                }
                buf[out_start..out_start + encoded.len()].copy_from_slice(&encoded);
                Reply::list_ok(encoded.len() as u64, windows.len() as u64)
            }
            Request::SetScene {
                window_id,
                caller_pid,
                is_admin,
                in_offset,
                in_len,
            } => self.handle_set_scene(window_id, caller_pid, is_admin, in_offset, in_len, vmo),
            Request::GetTree {
                window_id,
                out_offset,
                out_cap,
            } => {
                let Some(buf) = vmo else {
                    return Reply::error(UI_STATUS_NO_VMO);
                };
                let (out_start, cap) = match validate_vmo_range(out_offset, out_cap, buf.len()) {
                    Ok(r) => r,
                    Err(status) => return Reply::error(status),
                };
                let Some(win) = self.desktop.window(window_id) else {
                    return Reply::error(UI_STATUS_NOT_FOUND);
                };
                let ds = self.desktop.display_scale();
                let logical_tree;
                let tree_ref = if ds > 1 {
                    logical_tree = unscale_semantic_tree(&win.tree, ds);
                    &logical_tree
                } else {
                    &win.tree
                };
                let (encoded, count) = match a11y_display::encode_redacted_tree(tree_ref) {
                    Ok(res) => res,
                    Err(status) => return Reply::error(status),
                };
                if encoded.len() > cap {
                    return Reply::error(UI_STATUS_BOUNDS);
                }
                buf[out_start..out_start + encoded.len()].copy_from_slice(&encoded);
                Reply::list_ok(encoded.len() as u64, count as u64)
            }
            Request::DispatchAction {
                window_id,
                node_id,
                in_offset,
                in_len,
                admin_synthetic,
            } => self.handle_dispatch_action(
                window_id,
                node_id,
                in_offset,
                in_len,
                admin_synthetic,
                vmo,
            ),
            Request::PollEvent {
                window_id,
                caller_pid,
                is_admin,
                out_offset,
                out_cap,
            } => self.handle_poll_event(window_id, caller_pid, is_admin, out_offset, out_cap, vmo),
            Request::Capture {
                window_id,
                auth_rect,
                req_rect,
            } => {
                if self.desktop.has_trusted_prompt() {
                    return Reply::error(UI_STATUS_DENIED);
                }
                self.render_and_blit();
                let ds = self.desktop.display_scale();
                match self.desktop.capture_authorized_region(
                    window_id,
                    scale_rect(auth_rect, ds),
                    scale_rect(req_rect, ds),
                ) {
                    Ok(cap) => Reply::capture_ok(
                        cap.fnv1a_hash,
                        u64::from(cap.non_bg_pixels),
                        u64::from(cap.distinct_colors),
                        u64::from(unscale_u32(cap.rect.w, ds)),
                        u64::from(unscale_u32(cap.rect.h, ds)),
                    ),
                    Err(UiError::WindowNotFound) => Reply::error(UI_STATUS_NOT_FOUND),
                    Err(UiError::Unauthorized) => Reply::error(UI_STATUS_UNAUTHORIZED),
                    Err(UiError::Denied) => Reply::error(UI_STATUS_DENIED),
                    Err(UiError::OutOfBounds) => Reply::error(UI_STATUS_OUT_OF_BOUNDS),
                    Err(_) => Reply::error(UI_STATUS_INVALID),
                }
            }
            Request::Cursor => {
                let p = self.desktop.pointer();
                let ds = self.desktop.display_scale();
                Reply::cursor(
                    unscale_i32(p.x, ds),
                    unscale_i32(p.y, ds),
                    p.left_down,
                    p.visible,
                    self.input_devices,
                    self.events_received,
                )
            }
            Request::ResizeWindow { window_id, w, h } => self.handle_resize_window(window_id, w, h),
            Request::PollLaunch {
                out_offset,
                out_cap,
            } => self.handle_poll_launch(out_offset, out_cap, vmo),
            Request::ClipboardSet { in_offset, in_len } => {
                if in_len == 0 {
                    self.desktop.set_clipboard("");
                    return Reply::ok();
                }
                if in_len > rustic_ui::MAX_CLIPBOARD_BYTES as u64 {
                    return Reply::error(UI_STATUS_BOUNDS);
                }
                let Some(buf) = vmo else {
                    return Reply::error(UI_STATUS_NO_VMO);
                };
                let (start, len) = match validate_vmo_range(in_offset, in_len, buf.len()) {
                    Ok(r) => r,
                    Err(status) => return Reply::error(status),
                };
                let Ok(text) = core::str::from_utf8(&buf[start..start + len]) else {
                    return Reply::error(UI_STATUS_INVALID);
                };
                self.desktop.set_clipboard(text);
                Reply::list_ok(self.desktop.clipboard().len() as u64, 1)
            }
            Request::ClipboardGet {
                out_offset,
                out_cap,
            } => {
                let Some(buf) = vmo else {
                    return Reply::error(UI_STATUS_NO_VMO);
                };
                let (start, cap) = match validate_vmo_range(out_offset, out_cap, buf.len()) {
                    Ok(r) => r,
                    Err(status) => return Reply::error(status),
                };
                let bytes = self.desktop.clipboard().as_bytes();
                if bytes.len() > cap {
                    return Reply::error(UI_STATUS_BOUNDS);
                }
                buf[start..start + bytes.len()].copy_from_slice(bytes);
                Reply::list_ok(bytes.len() as u64, 1)
            }
            Request::PresentSurface {
                window_id,
                caller_pid,
                is_admin,
                in_offset,
                in_len,
                width,
                height,
                stride_pixels,
                scale,
            } => self.handle_present_surface(
                window_id,
                caller_pid,
                is_admin,
                in_offset,
                in_len,
                width,
                height,
                stride_pixels,
                scale,
                vmo,
            ),
            Request::SetKeymap { mode } => {
                match mode {
                    0 => {}
                    1 => self.desktop.set_keymap(Keymap::Us),
                    2 => self.desktop.set_keymap(Keymap::Es),
                    _ => return Reply::error(UI_STATUS_INVALID),
                }
                let code = match self.desktop.keymap() {
                    Keymap::Us => 1,
                    Keymap::Es => 2,
                };
                Reply::list_ok(code, 0)
            }
            Request::SetTheme { mode } => {
                match mode {
                    0 => {}
                    1 => {
                        self.desktop.set_theme(rustic_ui::ThemeMode::Dark);
                        self.render_and_blit();
                    }
                    2 => {
                        self.desktop.set_theme(rustic_ui::ThemeMode::Light);
                        self.render_and_blit();
                    }
                    _ => return Reply::error(UI_STATUS_INVALID),
                }
                let code = match self.desktop.theme() {
                    rustic_ui::ThemeMode::Dark => 1,
                    rustic_ui::ThemeMode::Light => 2,
                };
                Reply::list_ok(code, self.blits)
            }
            Request::Notify { in_offset, in_len } => {
                if in_len == 0 {
                    self.desktop.clear_notifications();
                    self.render_and_blit();
                    return Reply::list_ok(0, self.blits);
                }
                if in_len > 512 {
                    return Reply::error(UI_STATUS_BOUNDS);
                }
                let Some(buf) = vmo else {
                    return Reply::error(UI_STATUS_NO_VMO);
                };
                let (start, len) = match validate_vmo_range(in_offset, in_len, buf.len()) {
                    Ok(r) => r,
                    Err(status) => return Reply::error(status),
                };
                let Ok(raw) = core::str::from_utf8(&buf[start..start + len]) else {
                    return Reply::error(UI_STATUS_INVALID);
                };
                let (title, body) = raw.split_once('\n').unwrap_or((raw, ""));
                let id = self
                    .desktop
                    .push_notification(String::from(title), String::from(body));
                self.render_and_blit();
                Reply::list_ok(id, self.desktop.notifications().len() as u64)
            }
            Request::SetStatus {
                in_offset,
                in_len,
                volume_tagged,
                packed_ymd,
                packed_power,
            } => {
                let vol_opt = if (volume_tagged & 0x8000_0000) != 0 {
                    Some((volume_tagged & 0x7F).min(100) as u8)
                } else {
                    None
                };
                let ymd_opt = if packed_ymd != 0 {
                    let y = ((packed_ymd >> 16) & 0xFFFF) as u16;
                    let m = ((packed_ymd >> 8) & 0xFF) as u8;
                    let d = (packed_ymd & 0xFF) as u8;
                    Some((y, m, d))
                } else {
                    None
                };
                self.desktop.set_tray_telemetry(vol_opt, ymd_opt);
                if let Some(power) = rustic_ui::PowerStatus::unpack_u64(packed_power) {
                    self.desktop.set_power_status(Some(power));
                }
                if in_len == 0 {
                    self.desktop.set_status_text("");
                    self.render_and_blit();
                    return Reply::list_ok(0, self.blits);
                }
                if in_len > 128 {
                    return Reply::error(UI_STATUS_BOUNDS);
                }
                let Some(buf) = vmo else {
                    return Reply::error(UI_STATUS_NO_VMO);
                };
                let (start, len) = match validate_vmo_range(in_offset, in_len, buf.len()) {
                    Ok(r) => r,
                    Err(status) => return Reply::error(status),
                };
                let Ok(raw) = core::str::from_utf8(&buf[start..start + len]) else {
                    return Reply::error(UI_STATUS_INVALID);
                };
                self.desktop.set_status_text(raw);
                self.render_and_blit();
                Reply::list_ok(self.desktop.status_text().len() as u64, self.blits)
            }
            Request::Screenshot {
                out_offset,
                out_cap,
            } => {
                if self.desktop.has_trusted_prompt() {
                    return Reply::error(UI_STATUS_DENIED);
                }
                let Some(buf) = vmo else {
                    return Reply::error(UI_STATUS_NO_VMO);
                };
                let (start, cap) = match validate_vmo_range(out_offset, out_cap, buf.len()) {
                    Ok(r) => r,
                    Err(status) => return Reply::error(status),
                };
                self.render_and_blit();
                let Some((w, h, png)) = hidpi::encode_screenshot_png(&self.desktop, cap) else {
                    return Reply::error(UI_STATUS_BOUNDS);
                };
                buf[start..start + png.len()].copy_from_slice(&png);
                Reply::screenshot_ok(w, h, png.len() as u64)
            }
            Request::SetDisplayMode { width, height } => {
                if !(640..=MAX_DESKTOP_WIDTH).contains(&width)
                    || !(480..=MAX_DESKTOP_HEIGHT).contains(&height)
                    || !width.is_multiple_of(8)
                    || !height.is_multiple_of(8)
                {
                    return Reply::error(UI_STATUS_BOUNDS);
                }
                match self.sink.set_display_mode(width, height) {
                    Ok((actual_w, actual_h)) => {
                        let clamped_w = actual_w.min(MAX_DESKTOP_WIDTH);
                        let clamped_h = actual_h.min(MAX_DESKTOP_HEIGHT);
                        let _ = self.desktop.resize_desktop(clamped_w, clamped_h);
                        self.render_and_blit();
                        Reply::display_mode_ok(clamped_w, clamped_h, self.blits)
                    }
                    Err(status) => Reply::error(status),
                }
            }
            Request::PresentSurfaceRect(args) => self.handle_present_surface_rect(args, vmo),
            Request::Ext(ext) => self.dispatch_ext(ext, vmo),
            Request::AttachVmo { .. } | Request::Exit => Reply::error(UI_STATUS_INVALID),
        }
    }

    fn handle_open_window(
        &mut self,
        owner_pid: u64,
        title_offset: u64,
        title_len: u64,
        bounds: Rect,
        flags: u8,
        vmo: Option<&mut [u8]>,
    ) -> Reply {
        if bounds.w > MAX_DESKTOP_WIDTH || bounds.h > MAX_DESKTOP_HEIGHT {
            return Reply::error(UI_STATUS_INVALID);
        }
        let title = if title_len == 0 {
            String::new()
        } else {
            if title_len > MAX_TITLE_BYTES as u64 {
                return Reply::error(UI_STATUS_INVALID);
            }
            let Some(buf) = vmo else {
                return Reply::error(UI_STATUS_NO_VMO);
            };
            let (start, len) = match validate_vmo_range(title_offset, title_len, buf.len()) {
                Ok(r) => r,
                Err(status) => return Reply::error(status),
            };
            let Ok(text) = core::str::from_utf8(&buf[start..start + len]) else {
                return Reply::error(UI_STATUS_INVALID);
            };
            String::from(text)
        };

        let phys = scale_rect(bounds, self.desktop.display_scale());
        match self
            .desktop
            .open_window_with_flags(owner_pid, title, phys.x, phys.y, phys.w, phys.h, flags)
        {
            Ok(id) => {
                self.window_owners.insert(id, owner_pid);
                if flags != 0 {
                    self.window_flags.insert(id, flags);
                } else {
                    self.window_flags.remove(&id);
                }
                self.closed_events.remove(&id);
                self.on_window_opened_focus_sync(id);
                self.render_and_blit();
                Reply::window_opened(id)
            }
            Err(UiError::TooManyWindows) => Reply::error(UI_STATUS_FULL),
            Err(_) => Reply::error(UI_STATUS_INVALID),
        }
    }

    fn handle_set_scene(
        &mut self,
        window_id: WindowId,
        caller_pid: u64,
        is_admin: bool,
        in_offset: u64,
        in_len: u64,
        vmo: Option<&mut [u8]>,
    ) -> Reply {
        let Some(win) = self.desktop.window(window_id) else {
            return Reply::error(UI_STATUS_NOT_FOUND);
        };
        if !is_admin && win.owner_pid != caller_pid {
            return Reply::error(UI_STATUS_UNAUTHORIZED);
        }
        let client_rect = self.desktop.window_client_rect(win);
        let win_title = win.title.clone();

        let Some(buf) = vmo else {
            return Reply::error(UI_STATUS_NO_VMO);
        };
        let (start, len) = match validate_vmo_range(in_offset, in_len, buf.len()) {
            Ok(r) => r,
            Err(status) => return Reply::error(status),
        };
        let (nodes, cmds) = match decode_scene(&buf[start..start + len]) {
            Ok(parsed) => parsed,
            Err(status) => return Reply::error(status),
        };

        let ds = self.desktop.display_scale();
        let mut tree = if nodes.is_empty() {
            SemanticTree::for_window(win_title, client_rect)
        } else {
            let root = nodes
                .iter()
                .find(|n| n.id == 0)
                .map_or(nodes[0].id, |n| n.id);
            let mut t = SemanticTree { root, nodes };
            scale_semantic_tree(&mut t, ds);
            t
        };
        self.preserve_scene_focus_and_text(window_id, &mut tree);

        let mut replaced_chars: u64 = 0;
        if !cmds.is_empty() {
            let bg = self.desktop.shell_palette().window_bg;
            let mut surface = match self.desktop.take_window_surface(window_id) {
                Some(mut existing)
                    if existing.width() == client_rect.w && existing.height() == client_rect.h =>
                {
                    existing.clear(bg);
                    existing
                }
                _ => Surface::new(client_rect.w, client_rect.h, bg),
            };
            let dsu = u32::from(ds);
            for raw_cmd in cmds {
                match hidpi::scale_scene_cmd(raw_cmd, ds) {
                    SceneCmd::FillRect { x, y, w, h, color } => {
                        surface.fill_rect(Rect::new(x, y, w, h), Color::from_argb_u32(color));
                    }
                    SceneCmd::Border { x, y, w, h, color } => {
                        surface.draw_rect_outline(
                            Rect::new(x, y, w, h),
                            dsu,
                            Color::from_argb_u32(color),
                        );
                    }
                    SceneCmd::Text { x, y, color, text } => {
                        let stats = self.desktop.draw_scene_text(
                            &mut surface,
                            FontFamily::Sans,
                            DEFAULT_UI_FONT_PX.saturating_mul(dsu),
                            x,
                            y,
                            Color::from_argb_u32(color),
                            &text,
                            None,
                        );
                        replaced_chars =
                            replaced_chars.saturating_add(u64::from(stats.replaced_count));
                    }
                    SceneCmd::TextScaled {
                        x,
                        y,
                        color,
                        scale,
                        text,
                    } => {
                        let stats = self.desktop.draw_scene_text(
                            &mut surface,
                            FontFamily::Sans,
                            scaled_px_size(scale).saturating_mul(dsu),
                            x,
                            y,
                            Color::from_argb_u32(color),
                            &text,
                            None,
                        );
                        replaced_chars =
                            replaced_chars.saturating_add(u64::from(stats.replaced_count));
                    }
                    SceneCmd::TextMono { x, y, color, text } => {
                        let stats = self.desktop.draw_scene_text(
                            &mut surface,
                            FontFamily::Mono,
                            DEFAULT_MONO_FONT_PX.saturating_mul(dsu),
                            x,
                            y,
                            Color::from_argb_u32(color),
                            &text,
                            None,
                        );
                        replaced_chars =
                            replaced_chars.saturating_add(u64::from(stats.replaced_count));
                    }
                    SceneCmd::Image { x, y, w, h, argb } => {
                        surface.blit_argb_slice(x, y, w, h, &argb, None);
                    }
                    other => {
                        let rep = self.scene_v5.rasterize_cmd(&mut surface, other);
                        replaced_chars = replaced_chars.saturating_add(rep);
                    }
                }
            }
            if self.desktop.set_window_surface(window_id, surface).is_err() {
                return Reply::error(UI_STATUS_NOT_FOUND);
            }
        }

        if self.desktop.set_window_tree(window_id, tree).is_err() {
            return Reply::error(UI_STATUS_NOT_FOUND);
        }
        self.render_and_blit();
        Reply::scene_ok(replaced_chars, self.blits)
    }

    /// Presents a VMO-backed raw little-endian `0xAARRGGBB` offscreen pixel surface into
    /// `window_id` without disturbing its `RBus` semantic tree (`Gate G4` WebRender substrate).
    #[allow(clippy::too_many_arguments)]
    fn handle_present_surface(
        &mut self,
        window_id: WindowId,
        caller_pid: u64,
        is_admin: bool,
        in_offset: u64,
        in_len: u64,
        width: u32,
        height: u32,
        stride_pixels: u32,
        scale: u32,
        vmo: Option<&mut [u8]>,
    ) -> Reply {
        let Some(win) = self.desktop.window(window_id) else {
            return Reply::error(UI_STATUS_NOT_FOUND);
        };
        if !is_admin && win.owner_pid != caller_pid {
            return Reply::error(UI_STATUS_UNAUTHORIZED);
        }
        let client_rect = self.desktop.window_client_rect(win);
        if client_rect.is_empty() {
            return Reply::error(UI_STATUS_INVALID);
        }
        if width == 0 || height == 0 || width > MAX_DESKTOP_WIDTH || height > MAX_DESKTOP_HEIGHT {
            return Reply::error(UI_STATUS_INVALID);
        }
        let stride = if stride_pixels == 0 {
            width
        } else {
            stride_pixels
        };
        if stride < width || stride > MAX_DESKTOP_WIDTH {
            return Reply::error(UI_STATUS_INVALID);
        }
        let Some(buf) = vmo else {
            return Reply::error(UI_STATUS_NO_VMO);
        };
        let (start, len) = match validate_vmo_range(in_offset, in_len, buf.len()) {
            Ok(r) => r,
            Err(status) => return Reply::error(status),
        };
        let Some(required_bytes) = (stride as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(4))
        else {
            return Reply::error(UI_STATUS_BOUNDS);
        };
        if len < required_bytes {
            return Reply::error(UI_STATUS_BOUNDS);
        }
        let Some(pixel_count) = (width as usize).checked_mul(height as usize) else {
            return Reply::error(UI_STATUS_BOUNDS);
        };

        let raw = &buf[start..start + required_bytes];
        let mut argb = Vec::with_capacity(pixel_count);
        let row_stride_bytes = (stride as usize) * 4;
        for row in 0..(height as usize) {
            let row_off = row * row_stride_bytes;
            for col in 0..(width as usize) {
                let off = row_off + col * 4;
                argb.push(u32::from_le_bytes([
                    raw[off],
                    raw[off + 1],
                    raw[off + 2],
                    raw[off + 3],
                ]));
            }
        }

        let factor = hidpi::effective_surface_scale(
            width,
            height,
            scale,
            client_rect,
            self.desktop.display_scale(),
        );
        let surface = hidpi::build_presented_surface(client_rect, width, height, &argb, factor);
        if self.desktop.set_window_surface(window_id, surface).is_err() {
            return Reply::error(UI_STATUS_NOT_FOUND);
        }
        self.render_and_blit();
        Reply::scene_ok(pixel_count as u64, self.blits)
    }

    /// Blits a VMO-backed 1:1 `0xAARRGGBB` dirty tile into `args.window_id`'s persistent client
    /// surface, committing and blitting the desktop only when `args.commit` (flag bit 2) is set.
    fn handle_present_surface_rect(
        &mut self,
        args: PresentRectArgs,
        vmo: Option<&mut [u8]>,
    ) -> Reply {
        let Some(win) = self.desktop.window(args.window_id) else {
            return Reply::error(UI_STATUS_NOT_FOUND);
        };
        if !args.is_admin && win.owner_pid != args.caller_pid {
            return Reply::error(UI_STATUS_UNAUTHORIZED);
        }
        if self.desktop.window_client_rect(win).is_empty()
            || args.width == 0
            || args.height == 0
            || args.width > MAX_DESKTOP_WIDTH
            || args.height > MAX_DESKTOP_HEIGHT
        {
            return Reply::error(UI_STATUS_INVALID);
        }
        let Some(buf) = vmo else {
            return Reply::error(UI_STATUS_NO_VMO);
        };
        let (start, len) = match validate_vmo_range(args.in_offset, args.in_len, buf.len()) {
            Ok(r) => r,
            Err(status) => return Reply::error(status),
        };
        let Some(pixel_count) = (args.width as usize).checked_mul(args.height as usize) else {
            return Reply::error(UI_STATUS_BOUNDS);
        };
        let Some(required_bytes) = pixel_count.checked_mul(4) else {
            return Reply::error(UI_STATUS_BOUNDS);
        };
        if len < required_bytes {
            return Reply::error(UI_STATUS_BOUNDS);
        }
        let raw = &buf[start..start + required_bytes];
        let mut argb = Vec::with_capacity(pixel_count);
        for chunk in raw.as_chunks::<4>().0 {
            argb.push(u32::from_le_bytes(*chunk));
        }
        let Some((dst_x, dst_y, w, h, pixels)) = hidpi::scale_surface_rect_tile(
            args.dst_x,
            args.dst_y,
            args.width,
            args.height,
            argb,
            self.desktop.display_scale(),
        ) else {
            return Reply::error(UI_STATUS_BOUNDS);
        };
        match self.desktop.blit_window_surface_rect(
            args.window_id,
            dst_x,
            dst_y,
            w,
            h,
            &pixels,
            args.reset,
        ) {
            Ok(()) => {}
            Err(UiError::WindowNotFound) => return Reply::error(UI_STATUS_NOT_FOUND),
            Err(UiError::OutOfBounds) => return Reply::error(UI_STATUS_OUT_OF_BOUNDS),
            Err(_) => return Reply::error(UI_STATUS_INVALID),
        }
        if args.commit {
            self.render_and_blit();
        }
        reply_present_rect(pixel_count as u64, self.blits)
    }

    fn handle_dispatch_action(
        &mut self,
        window_id: WindowId,
        node_id: u32,
        in_offset: u64,
        in_len: u64,
        admin_synthetic: bool,
        vmo: Option<&mut [u8]>,
    ) -> Reply {
        if self.desktop.has_trusted_prompt() {
            return Reply::error(UI_STATUS_DENIED);
        }
        if self.desktop.window(window_id).is_none() {
            return Reply::error(UI_STATUS_NOT_FOUND);
        }
        let Some(buf) = vmo else {
            return Reply::error(UI_STATUS_NO_VMO);
        };
        let (start, len) = match validate_vmo_range(in_offset, in_len, buf.len()) {
            Ok(r) => r,
            Err(status) => return Reply::error(status),
        };
        let (action, arg) = match decode_action_payload(&buf[start..start + len]) {
            Ok(parsed) => parsed,
            Err(status) => return Reply::error(status),
        };
        if self
            .events
            .get(&window_id)
            .is_some_and(|q| q.len() >= MAX_EVENTS_PER_WINDOW)
        {
            return Reply::error(UI_STATUS_FULL);
        }

        let event = if action == "close" && node_id == 0 {
            ActionEvent {
                window_id,
                node_id: 0,
                action,
                arg,
            }
        } else {
            match self
                .desktop
                .dispatch_action(window_id, node_id, &action, &arg)
            {
                Ok(ev) => ev,
                Err(UiError::WindowNotFound | UiError::NodeNotFound) => {
                    return Reply::error(UI_STATUS_NOT_FOUND);
                }
                Err(UiError::UnsupportedAction) => return Reply::error(UI_STATUS_UNSUPPORTED),
                Err(_) => return Reply::error(UI_STATUS_INVALID),
            }
        };

        let queue = self.events.entry(window_id).or_default();
        queue.push_back(QueuedEvent {
            event,
            origin: InputOrigin::Synthetic,
            admin_synthetic,
        });
        let queued = queue.len() as u64;
        self.render_and_blit();
        Reply::action_ok(queued)
    }

    fn handle_poll_event(
        &mut self,
        window_id: WindowId,
        caller_pid: u64,
        is_admin: bool,
        out_offset: u64,
        out_cap: u64,
        vmo: Option<&mut [u8]>,
    ) -> Reply {
        if let Some(win) = self.desktop.window(window_id) {
            if !is_admin && win.owner_pid != caller_pid {
                return Reply::error(UI_STATUS_UNAUTHORIZED);
            }
            let Some(buf) = vmo else {
                return Reply::error(UI_STATUS_NO_VMO);
            };
            let (out_start, cap) = match validate_vmo_range(out_offset, out_cap, buf.len()) {
                Ok(r) => r,
                Err(status) => return Reply::error(status),
            };

            let Some(front) = self.events.get(&window_id).and_then(VecDeque::front) else {
                return Reply::poll_empty();
            };
            let encoded = match encode_action_payload(&front.event.action, &front.event.arg) {
                Ok(bytes) => bytes,
                Err(status) => return Reply::error(status),
            };
            if encoded.len() > cap {
                return Reply::error(UI_STATUS_BOUNDS);
            }
            let node_id = front.event.node_id;
            let origin_flags = pack_event_origin_flags(front.origin, front.admin_synthetic);
            buf[out_start..out_start + encoded.len()].copy_from_slice(&encoded);
            if let Some(queue) = self.events.get_mut(&window_id) {
                let _ = queue.pop_front();
            }
            return Reply::poll_event_with_origin(node_id, encoded.len() as u64, origin_flags);
        }

        if let Some(owner_pid) = self.closed_events.get(&window_id).map(|(pid, _)| *pid) {
            if !is_admin && owner_pid != caller_pid {
                return Reply::error(UI_STATUS_UNAUTHORIZED);
            }
            let Some(buf) = vmo else {
                return Reply::error(UI_STATUS_NO_VMO);
            };
            let (out_start, cap) = match validate_vmo_range(out_offset, out_cap, buf.len()) {
                Ok(r) => r,
                Err(status) => return Reply::error(status),
            };
            let Some(front) = self
                .closed_events
                .get(&window_id)
                .and_then(|(_, q)| q.front())
            else {
                self.closed_events.remove(&window_id);
                return Reply::error(UI_STATUS_NOT_FOUND);
            };
            let encoded = match encode_action_payload(&front.event.action, &front.event.arg) {
                Ok(bytes) => bytes,
                Err(status) => return Reply::error(status),
            };
            if encoded.len() > cap {
                return Reply::error(UI_STATUS_BOUNDS);
            }
            let node_id = front.event.node_id;
            let origin_flags = pack_event_origin_flags(front.origin, front.admin_synthetic);
            buf[out_start..out_start + encoded.len()].copy_from_slice(&encoded);
            let remove_entry = if let Some((_, queue)) = self.closed_events.get_mut(&window_id) {
                let _ = queue.pop_front();
                queue.is_empty()
            } else {
                true
            };
            if remove_entry {
                self.closed_events.remove(&window_id);
            }
            return Reply::poll_event_with_origin(node_id, encoded.len() as u64, origin_flags);
        }

        Reply::error(UI_STATUS_NOT_FOUND)
    }

    pub(super) fn push_window_resize_event(&mut self, window_id: WindowId) {
        let Some(client) = self
            .desktop
            .window(window_id)
            .map(|w| self.desktop.window_client_rect(w))
        else {
            return;
        };
        let ds = self.desktop.display_scale();
        let q = self.events.entry(window_id).or_default();
        let arg = format!(
            "{}x{}",
            unscale_u32(client.w, ds),
            unscale_u32(client.h, ds)
        );
        if let Some(last) = q.back_mut()
            && last.event.action == "resize"
        {
            last.event.arg = arg;
            return;
        }
        if q.len() >= MAX_EVENTS_PER_WINDOW {
            let _ = q.pop_front();
        }
        q.push_back(QueuedEvent {
            event: ActionEvent {
                window_id,
                node_id: 0,
                action: String::from("resize"),
                arg,
            },
            origin: InputOrigin::Hardware,
            admin_synthetic: false,
        });
    }

    fn handle_resize_window(&mut self, window_id: WindowId, w: u32, h: u32) -> Reply {
        let ds = self.desktop.display_scale();
        match self
            .desktop
            .resize_window(window_id, scale_u32(w, ds), scale_u32(h, ds))
        {
            Ok(bounds) => {
                self.push_window_resize_event(window_id);
                self.render_and_blit();
                Reply::resized(unscale_u32(bounds.w, ds), unscale_u32(bounds.h, ds))
            }
            Err(UiError::WindowNotFound) => Reply::error(UI_STATUS_NOT_FOUND),
            Err(_) => Reply::error(UI_STATUS_INVALID),
        }
    }

    fn handle_poll_launch(
        &mut self,
        out_offset: u64,
        out_cap: u64,
        vmo: Option<&mut [u8]>,
    ) -> Reply {
        let Some(buf) = vmo else {
            return Reply::error(UI_STATUS_NO_VMO);
        };
        let (out_start, cap) = match validate_vmo_range(out_offset, out_cap, buf.len()) {
            Ok(r) => r,
            Err(status) => return Reply::error(status),
        };
        let Some(front) = self.launch_queue.front() else {
            return Reply::poll_launch_empty();
        };
        let bytes = front.as_bytes();
        if bytes.len() > cap {
            return Reply::error(UI_STATUS_BOUNDS);
        }
        buf[out_start..out_start + bytes.len()].copy_from_slice(bytes);
        let written = bytes.len() as u64;
        let _ = self.launch_queue.pop_front();
        Reply::poll_launch(written)
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::run;

#[cfg(test)]
mod focus_tests;
#[cfg(test)]
mod tests;
