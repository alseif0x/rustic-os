// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` compositor service state machine and Ring-3 IPC event loop.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_ui::{
    ABS_MAX, ABS_X, ABS_Y, ActionEvent, Color, Desktop, DesktopOutcome, EV_ABS, EV_SYN, InputEvent,
    Keymap, PixelFormat, Rect, SemanticTree, Surface, UiError, WindowChrome, WindowId,
    decode_evdev, draw_text, draw_text_aa,
};

use crate::wire::{
    MAX_TITLE_BYTES, Reply, Request, SceneCmd, UI_STATUS_BOUNDS, UI_STATUS_FULL, UI_STATUS_INVALID,
    UI_STATUS_NO_VMO, UI_STATUS_NOT_FOUND, UI_STATUS_OUT_OF_BOUNDS, UI_STATUS_UNAUTHORIZED,
    UI_STATUS_UNSUPPORTED, decode_action_payload, decode_scene, encode_action_payload, encode_tree,
    encode_windows, validate_vmo_range,
};

/// Maximum queued semantic action events retained per open window.
pub const MAX_EVENTS_PER_WINDOW: usize = 32;
/// Maximum recently closed windows whose pending close event is retained for graceful app exit.
pub const MAX_CLOSED_EVENT_WINDOWS: usize = 16;
/// Maximum queued taskbar launcher app requests retained until polled by `supervisor`.
pub const MAX_LAUNCH_QUEUE: usize = 16;
/// Maximum composited desktop width (supports FullHD `1920x1080` / `1920x1200` displays).
pub const MAX_DESKTOP_WIDTH: u32 = 1920;
/// Maximum composited desktop height (supports FullHD `1920x1080` / `1920x1200` displays).
pub const MAX_DESKTOP_HEIGHT: u32 = 1200;

/// Output framebuffer sink for composited dirty rectangles.
///
/// Backed by the real exclusive UEFI GOP [`rustic_sdk::hw::Framebuffer`] on guest targets
/// (or [`HeadlessSink`] when no GOP framebuffer is exposed) and mocked in host unit tests.
pub trait BlitSink {
    fn is_gop(&self) -> bool;
    fn is_gpu_accel(&self) -> bool {
        false
    }
    fn bpp(&self) -> u8;
    fn pitch(&self) -> u32;
    fn fb_width(&self) -> u32;
    fn fb_height(&self) -> u32;
    fn pixel_format(&self) -> PixelFormat;
    fn write_row_u32(&mut self, byte_offset: usize, pixels: &[u32]);
    fn write_row_bytes(&mut self, byte_offset: usize, bytes: &[u8]);
    /// Optional 2D hardware-accelerated present path (e.g. `virtio-gpu-drv`).
    /// Returns `Some(true)` if the dirty rectangle was presented via GPU 2D acceleration,
    /// `Some(false)` if rejected, or `None` to fall back to row-wise linear framebuffer blitting.
    fn present_rect(&mut self, _rect: Rect, _surface: &Surface) -> Option<bool> {
        None
    }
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

/// Pure `#![no_std]` multi-window compositor service owning [`Desktop`], per-window
/// FIFO action event queues, and GOP dirty-rect blitting.
pub struct CompositorService<S: BlitSink> {
    desktop: Desktop,
    sink: S,
    blits: u64,
    input_devices: u64,
    events_received: u64,
    events: BTreeMap<WindowId, VecDeque<ActionEvent>>,
    window_owners: BTreeMap<WindowId, u64>,
    closed_events: BTreeMap<WindowId, (u64, VecDeque<ActionEvent>)>,
    launch_queue: VecDeque<String>,
    abs_x: u16,
    abs_y: u16,
    abs_pending: bool,
    row_u32: Vec<u32>,
    row_bytes: Vec<u8>,
}

impl<S: BlitSink> CompositorService<S> {
    /// Creates a compositor service of `width x height` pixels and renders the initial desktop frame.
    pub fn new(width: u32, height: u32, sink: S) -> Self {
        let mut service = Self {
            desktop: Desktop::new(width, height),
            sink,
            blits: 0,
            input_devices: 0,
            events_received: 0,
            events: BTreeMap::new(),
            window_owners: BTreeMap::new(),
            closed_events: BTreeMap::new(),
            launch_queue: VecDeque::new(),
            abs_x: 0,
            abs_y: 0,
            abs_pending: false,
            row_u32: Vec::new(),
            row_bytes: Vec::new(),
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
    fn handle_input_event_deferred(&mut self, event: InputEvent) {
        let outcomes = self.desktop.handle_input(event);
        for outcome in outcomes {
            match outcome {
                DesktopOutcome::Action(ev) => {
                    if self.desktop.window(ev.window_id).is_some() {
                        let q = self.events.entry(ev.window_id).or_default();
                        if q.len() >= MAX_EVENTS_PER_WINDOW {
                            let _ = q.pop_front();
                        }
                        q.push_back(ev);
                    } else {
                        let owner_pid = self
                            .window_owners
                            .remove(&ev.window_id)
                            .or_else(|| self.closed_events.get(&ev.window_id).map(|(pid, _)| *pid))
                            .unwrap_or(0);
                        self.record_closed_event(ev.window_id, owner_pid, ev);
                    }
                }
                DesktopOutcome::WindowClosed(win_id) => {
                    self.events.remove(&win_id);
                    if !self.closed_events.contains_key(&win_id) {
                        let owner_pid = self.window_owners.remove(&win_id).unwrap_or(0);
                        self.record_closed_event(
                            win_id,
                            owner_pid,
                            ActionEvent {
                                window_id: win_id,
                                node_id: 0,
                                action: String::from("close"),
                                arg: String::new(),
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
                DesktopOutcome::WindowMoved { .. }
                | DesktopOutcome::WindowResized { .. }
                | DesktopOutcome::WindowActivated(_) => {}
            }
        }
    }

    /// Feeds one normalized [`InputEvent`] into [`Desktop::handle_input`], enqueues emitted
    /// semantic/close events, and blits dirty regions to the output sink.
    pub fn handle_input_event(&mut self, event: InputEvent) {
        self.handle_input_event_deferred(event);
        self.render_and_blit();
    }

    /// Processes one raw Linux evdev `(ev_type, code, value)` packet without immediate blit.
    pub fn handle_raw_evdev_deferred(&mut self, ev_type: u16, code: u16, value: u32) {
        self.events_received = self.events_received.saturating_add(1);
        if ev_type == EV_ABS {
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
            if self.abs_pending {
                self.abs_pending = false;
                self.handle_input_event_deferred(InputEvent::PointerMoveAbs {
                    x_norm: self.abs_x,
                    y_norm: self.abs_y,
                });
            }
            return;
        }
        if self.abs_pending {
            self.abs_pending = false;
            self.handle_input_event_deferred(InputEvent::PointerMoveAbs {
                x_norm: self.abs_x,
                y_norm: self.abs_y,
            });
        }
        if let Some(ev) = decode_evdev(ev_type, code, value) {
            self.handle_input_event_deferred(ev);
        }
    }

    /// Processes one raw Linux evdev `(ev_type, code, value)` packet from `virtio-input-drv`,
    /// batching `ABS_X` + `ABS_Y` across `EV_SYN` into single diagonal pointer moves.
    pub fn handle_raw_evdev(&mut self, ev_type: u16, code: u16, value: u32) {
        self.handle_raw_evdev_deferred(ev_type, code, value);
        self.render_and_blit();
    }

    fn record_closed_event(&mut self, win_id: WindowId, owner_pid: u64, ev: ActionEvent) {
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

    /// Number of dirty-rect blit passes pushed to the hardware GOP or VirtIO-GPU framebuffer.
    pub fn blits(&self) -> u64 {
        self.blits
    }

    /// Gracefully shuts down any attached hardware display driver sink.
    pub fn shutdown_sink(&mut self) {
        self.sink.shutdown();
    }

    /// Renders pending desktop damage and blits dirty rects into the display sink when present.
    pub fn render_and_blit(&mut self) {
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
            self.blits = self.blits.saturating_add(1);
        }
    }

    /// Dispatches one decoded IPC [`Request`] (excluding `AttachVmo` and `Exit`)
    /// against this service and an optional attached shared VMO slice.
    pub fn dispatch(&mut self, request: Request, vmo: Option<&mut [u8]>) -> Reply {
        match request {
            Request::Info => Reply::info_with_flags(
                self.desktop.width(),
                self.desktop.height(),
                self.sink.bpp(),
                self.sink.is_gop(),
                self.sink.is_gpu_accel(),
                self.desktop.list_windows().len() as u64,
                self.blits,
            ),
            Request::OpenWindow {
                owner_pid,
                title_offset,
                title_len,
                bounds,
            } => self.handle_open_window(owner_pid, title_offset, title_len, bounds, vmo),
            Request::ActivateWindow { window_id } => {
                match self.desktop.activate_window(window_id) {
                    Ok(()) => {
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
                let windows = self.desktop.list_windows();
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
                let (encoded, count) = match encode_tree(&win.tree) {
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
            } => self.handle_dispatch_action(window_id, node_id, in_offset, in_len, vmo),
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
                self.render_and_blit();
                match self
                    .desktop
                    .capture_authorized_region(window_id, auth_rect, req_rect)
                {
                    Ok(cap) => Reply::capture_ok(
                        cap.fnv1a_hash,
                        u64::from(cap.non_bg_pixels),
                        u64::from(cap.distinct_colors),
                        u64::from(cap.rect.w),
                        u64::from(cap.rect.h),
                    ),
                    Err(UiError::WindowNotFound) => Reply::error(UI_STATUS_NOT_FOUND),
                    Err(UiError::Unauthorized) => Reply::error(UI_STATUS_UNAUTHORIZED),
                    Err(UiError::OutOfBounds) => Reply::error(UI_STATUS_OUT_OF_BOUNDS),
                    Err(_) => Reply::error(UI_STATUS_INVALID),
                }
            }
            Request::Cursor => {
                let p = self.desktop.pointer();
                Reply::cursor(
                    p.x,
                    p.y,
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
                let Some(buf) = vmo else {
                    return Reply::error(UI_STATUS_NO_VMO);
                };
                let (start, cap) = match validate_vmo_range(out_offset, out_cap, buf.len()) {
                    Ok(r) => r,
                    Err(status) => return Reply::error(status),
                };
                self.render_and_blit();
                let Some((w, h, png)) =
                    rustic_ui::encode_surface_png(self.desktop.surface(), Some(cap))
                else {
                    return Reply::error(UI_STATUS_BOUNDS);
                };
                buf[start..start + png.len()].copy_from_slice(&png);
                Reply::screenshot_ok(w, h, png.len() as u64)
            }
            Request::AttachVmo { .. } | Request::Exit => Reply::error(UI_STATUS_INVALID),
        }
    }

    fn handle_open_window(
        &mut self,
        owner_pid: u64,
        title_offset: u64,
        title_len: u64,
        bounds: Rect,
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

        match self.desktop.open_window(owner_pid, title, bounds) {
            Ok(id) => {
                self.window_owners.insert(id, owner_pid);
                self.closed_events.remove(&id);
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
        let client_rect = win.client_rect();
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

        let mut tree = if nodes.is_empty() {
            SemanticTree::for_window(win_title, client_rect)
        } else {
            let root = nodes
                .iter()
                .find(|n| n.id == 0)
                .map_or(nodes[0].id, |n| n.id);
            SemanticTree { root, nodes }
        };

        // Preserve live `TextInput` buffers and keyboard focus while the app still has unconsumed
        // `focus`, `click`, or `set_value` events queued, preventing a stale `set_scene` from
        // overwriting newer keystrokes or stealing focus back to the previous field (e.g. from
        // password -> user or notes -> password after a mouse click).
        if let Some(pending) = self.events.get(&window_id)
            && let Some(old_win) = self.desktop.window(window_id)
        {
            let mut preserve_focus = false;
            for ev in pending {
                if ev.action == "focus" || ev.action == "click" {
                    preserve_focus = true;
                } else if ev.action == "set_value" {
                    preserve_focus = true;
                    if let Some(old_node) = old_win.tree.get(ev.node_id)
                        && old_node.role == rustic_ui::Role::TextInput
                        && let Some(new_node) = tree.get_mut(ev.node_id)
                        && new_node.role == rustic_ui::Role::TextInput
                    {
                        new_node.value = old_node.value.clone();
                    }
                }
            }
            if preserve_focus
                && let Some(old_focused) = old_win.tree.focused_node()
                && tree.get(old_focused).is_some()
            {
                tree.set_focus(old_focused);
            }
        }

        let mut replaced_chars: u64 = 0;
        if !cmds.is_empty() {
            let mut surface = Surface::new(client_rect.w, client_rect.h, Color::WHITE);
            for cmd in cmds {
                match cmd {
                    SceneCmd::FillRect { x, y, w, h, color } => {
                        surface.fill_rect(Rect::new(x, y, w, h), Color::from_argb_u32(color));
                    }
                    SceneCmd::Border { x, y, w, h, color } => {
                        surface.draw_rect_outline(
                            Rect::new(x, y, w, h),
                            1,
                            Color::from_argb_u32(color),
                        );
                    }
                    SceneCmd::Text { x, y, color, text } => {
                        let stats =
                            draw_text(&mut surface, x, y, Color::from_argb_u32(color), &text, None);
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
                        let stats = draw_text_aa(
                            &mut surface,
                            x,
                            y,
                            Color::from_argb_u32(color),
                            &text,
                            u32::from(scale.clamp(1, 3)),
                            None,
                        );
                        replaced_chars =
                            replaced_chars.saturating_add(u64::from(stats.replaced_count));
                    }
                    SceneCmd::Image { x, y, w, h, argb } => {
                        surface.blit_argb_slice(x, y, w, h, &argb, None);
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
        let client_rect = win.client_rect();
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

        let mut surface = Surface::new(
            client_rect.w,
            client_rect.h,
            Color::from_argb_u32(0xFF14_1922),
        );
        let factor = if scale <= 1 { 1 } else { scale.min(4) };
        if factor == 1 {
            surface.blit_argb_slice(0, 0, width, height, &argb, None);
        } else {
            let sw = width.saturating_mul(factor);
            let sh = height.saturating_mul(factor);
            if sw <= MAX_DESKTOP_WIDTH
                && sh <= MAX_DESKTOP_HEIGHT
                && let Some(total) = (sw as usize).checked_mul(sh as usize)
            {
                let mut scaled = Vec::with_capacity(total);
                for sy in 0..sh {
                    let src_row = ((sy / factor) as usize) * (width as usize);
                    for sx in 0..sw {
                        let px = argb[src_row + (sx / factor) as usize];
                        scaled.push(px);
                    }
                }
                surface.blit_argb_slice(0, 0, sw, sh, &scaled, None);
            } else {
                surface.blit_argb_slice(0, 0, width, height, &argb, None);
            }
        }
        if self.desktop.set_window_surface(window_id, surface).is_err() {
            return Reply::error(UI_STATUS_NOT_FOUND);
        }
        self.render_and_blit();
        Reply::scene_ok(pixel_count as u64, self.blits)
    }

    fn handle_dispatch_action(
        &mut self,
        window_id: WindowId,
        node_id: u32,
        in_offset: u64,
        in_len: u64,
        vmo: Option<&mut [u8]>,
    ) -> Reply {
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
        queue.push_back(event);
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
            let encoded = match encode_action_payload(&front.action, &front.arg) {
                Ok(bytes) => bytes,
                Err(status) => return Reply::error(status),
            };
            if encoded.len() > cap {
                return Reply::error(UI_STATUS_BOUNDS);
            }
            let node_id = front.node_id;
            buf[out_start..out_start + encoded.len()].copy_from_slice(&encoded);
            if let Some(queue) = self.events.get_mut(&window_id) {
                let _ = queue.pop_front();
            }
            return Reply::poll_event(node_id, encoded.len() as u64);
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
            let encoded = match encode_action_payload(&front.action, &front.arg) {
                Ok(bytes) => bytes,
                Err(status) => return Reply::error(status),
            };
            if encoded.len() > cap {
                return Reply::error(UI_STATUS_BOUNDS);
            }
            let node_id = front.node_id;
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
            return Reply::poll_event(node_id, encoded.len() as u64);
        }

        Reply::error(UI_STATUS_NOT_FOUND)
    }

    fn handle_resize_window(&mut self, window_id: WindowId, w: u32, h: u32) -> Reply {
        match self.desktop.resize_window(window_id, w, h) {
            Ok(bounds) => {
                let client = WindowChrome::client_rect(bounds);
                let q = self.events.entry(window_id).or_default();
                if q.len() >= MAX_EVENTS_PER_WINDOW {
                    let _ = q.pop_front();
                }
                q.push_back(ActionEvent {
                    window_id,
                    node_id: 0,
                    action: String::from("resize"),
                    arg: format!("{}x{}", client.w, client.h),
                });
                self.render_and_blit();
                Reply::resized(bounds.w, bounds.h)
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
mod guest {
    use super::*;
    use rustic_sdk::{
        abi::{ipc as ipc_abi, runtime as rt_abi},
        hw::Framebuffer,
        ipc::{Endpoint, Message},
        runtime as sdk_runtime,
        vmo::{RIGHT_MAP, RIGHT_READ, Vmo, VmoMapping},
    };

    const IDLE_WAIT_TICKS: u64 = 50;
    const INPUT_WAIT_TICKS: u64 = 4;
    const INPUT_OP_INFO: u64 = 2;
    const INPUT_OP_POLL: u64 = 3;
    const INPUT_OP_EXIT: u64 = 4;
    const INPUT_STATUS_OK: u64 = 0;
    const INPUT_RPC_TIMEOUT_TICKS: u64 = 100;

    const GPU_OP_ATTACH_VMO: u64 = 1;
    const GPU_OP_INFO: u64 = 2;
    const GPU_OP_PRESENT: u64 = 3;
    const GPU_OP_EXIT: u64 = 4;
    const GPU_STATUS_OK: u64 = 0;
    const GPU_STAGING_PAGES: u64 = 64;
    const GPU_RPC_TIMEOUT_TICKS: u64 = 250;

    struct InputClient {
        endpoint: Endpoint,
        next_corr: u64,
    }

    impl InputClient {
        fn new(endpoint: Endpoint) -> Self {
            Self {
                endpoint,
                next_corr: 1,
            }
        }

        fn rpc(&mut self, words: [u64; 8]) -> Result<[u64; 8], ()> {
            let corr = self.next_corr;
            self.next_corr = corr.wrapping_add(1).max(1);
            let encoded = rt_abi::encode(words);
            let msg = Message::new(corr, &encoded).map_err(|_| ())?;
            let deadline = sdk_runtime::clock().saturating_add(INPUT_RPC_TIMEOUT_TICKS);

            loop {
                match self.endpoint.send(&msg) {
                    Ok(()) => break,
                    Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                        if sdk_runtime::clock() >= deadline {
                            return Err(());
                        }
                        sdk_runtime::wait_set(&[self.endpoint.token()], 2).map_err(|_| ())?;
                    }
                    Err(_) => return Err(()),
                }
            }

            loop {
                match self.endpoint.receive() {
                    Ok(reply) => {
                        if reply.correlation() != corr {
                            return Err(());
                        }
                        return rt_abi::decode(reply.payload()).map_err(|_| ());
                    }
                    Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                        if sdk_runtime::clock() >= deadline {
                            return Err(());
                        }
                        sdk_runtime::wait_set(&[self.endpoint.token()], 2).map_err(|_| ())?;
                    }
                    Err(_) => return Err(()),
                }
            }
        }

        fn info(&mut self) -> Option<u64> {
            let reply = self.rpc([INPUT_OP_INFO, 0, 0, 0, 0, 0, 0, 0]).ok()?;
            (reply[0] == INPUT_STATUS_OK).then_some(reply[1])
        }

        fn poll(&mut self) -> Result<(usize, [u64; 6]), ()> {
            let reply = self.rpc([INPUT_OP_POLL, 0, 0, 0, 0, 0, 0, 0])?;
            if reply[0] != INPUT_STATUS_OK {
                return Err(());
            }
            let count = (reply[1] as usize).min(6);
            Ok((
                count,
                [reply[2], reply[3], reply[4], reply[5], reply[6], reply[7]],
            ))
        }

        fn shutdown(mut self) {
            let _ = self.rpc([INPUT_OP_EXIT, 0, 0, 0, 0, 0, 0, 0]);
            let _ = self.endpoint.close();
        }
    }

    struct VirtioGpuClient {
        endpoint: Option<Endpoint>,
        vmo: Option<Vmo>,
        mapping: Option<VmoMapping>,
        width: u32,
        height: u32,
        stride: u32,
        next_corr: u64,
    }

    impl VirtioGpuClient {
        fn open(gpu_ep: u64) -> Option<Self> {
            let endpoint = Endpoint::from_bootstrap(gpu_ep);
            let mut client = Self {
                endpoint: Some(endpoint),
                vmo: None,
                mapping: None,
                width: 0,
                height: 0,
                stride: 0,
                next_corr: 1,
            };
            let Ok(info) = client.rpc([GPU_OP_INFO, 0, 0, 0, 0, 0, 0, 0]) else {
                client.shutdown_inner();
                return None;
            };
            if info[0] != GPU_STATUS_OK {
                client.shutdown_inner();
                return None;
            }
            let Ok(width) = u32::try_from(info[1]) else {
                client.shutdown_inner();
                return None;
            };
            let Ok(height) = u32::try_from(info[2]) else {
                client.shutdown_inner();
                return None;
            };
            let Ok(stride) = u32::try_from(info[3]) else {
                client.shutdown_inner();
                return None;
            };
            if width == 0 || height == 0 || stride != width.saturating_mul(4) {
                client.shutdown_inner();
                return None;
            }
            let Ok(vmo) = Vmo::create(GPU_STAGING_PAGES) else {
                client.shutdown_inner();
                return None;
            };
            let Ok(mapping) = vmo.map(true) else {
                let _ = vmo.close();
                client.shutdown_inner();
                return None;
            };
            let peer_handle = {
                let Some(ep) = client.endpoint.as_ref() else {
                    let _ = mapping.unmap();
                    let _ = vmo.close();
                    return None;
                };
                match vmo.share(ep, RIGHT_READ | RIGHT_MAP) {
                    Ok(h) => h,
                    Err(_) => {
                        let _ = mapping.unmap();
                        let _ = vmo.close();
                        client.shutdown_inner();
                        return None;
                    }
                }
            };
            let vmo_bytes = mapping.len() as u64;
            client.vmo = Some(vmo);
            client.mapping = Some(mapping);
            let Ok(attach) = client.rpc([GPU_OP_ATTACH_VMO, peer_handle, vmo_bytes, 0, 0, 0, 0, 0])
            else {
                client.shutdown_inner();
                return None;
            };
            if attach[0] != GPU_STATUS_OK {
                client.shutdown_inner();
                return None;
            }
            client.width = width;
            client.height = height;
            client.stride = stride;
            Some(client)
        }

        fn rpc(&mut self, words: [u64; 8]) -> Result<[u64; 8], ()> {
            let endpoint = self.endpoint.as_ref().ok_or(())?;
            let corr = self.next_corr;
            self.next_corr = corr.wrapping_add(1).max(1);
            let encoded = rt_abi::encode(words);
            let msg = Message::new(corr, &encoded).map_err(|_| ())?;
            let deadline = sdk_runtime::clock().saturating_add(GPU_RPC_TIMEOUT_TICKS);

            loop {
                match endpoint.send(&msg) {
                    Ok(()) => break,
                    Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                        if sdk_runtime::clock() >= deadline {
                            return Err(());
                        }
                        sdk_runtime::wait_set(&[endpoint.token()], 2).map_err(|_| ())?;
                    }
                    Err(_) => return Err(()),
                }
            }

            loop {
                match endpoint.receive() {
                    Ok(reply) => {
                        if reply.correlation() != corr {
                            return Err(());
                        }
                        return rt_abi::decode(reply.payload()).map_err(|_| ());
                    }
                    Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                        if sdk_runtime::clock() >= deadline {
                            return Err(());
                        }
                        sdk_runtime::wait_set(&[endpoint.token()], 2).map_err(|_| ())?;
                    }
                    Err(_) => return Err(()),
                }
            }
        }

        fn present_rect(&mut self, rect: Rect, surface: &Surface) -> bool {
            if rect.w == 0 || rect.h == 0 || self.endpoint.is_none() {
                return false;
            }
            let row_bytes = (rect.w as usize).saturating_mul(4);
            let vmo_len = self.mapping.as_ref().map_or(0, VmoMapping::len);
            if row_bytes == 0 || vmo_len < row_bytes {
                return false;
            }
            let max_rows = (vmo_len / row_bytes).max(1);
            let surf_w = surface.width() as usize;
            let pixels = surface.pixels();
            let x0 = rect.x as usize;
            let cols = rect.w as usize;
            let mut y_off = 0usize;
            while y_off < rect.h as usize {
                let strip_h = (rect.h as usize - y_off).min(max_rows);
                {
                    let Some(mapping) = self.mapping.as_mut() else {
                        return false;
                    };
                    let Some(dst) = mapping.as_mut_slice() else {
                        return false;
                    };
                    for row in 0..strip_h {
                        let y = rect.y as usize + y_off + row;
                        let src_start = y * surf_w + x0;
                        let dst_row_start = row * row_bytes;
                        for (col, &argb) in pixels[src_start..src_start + cols].iter().enumerate() {
                            let packed = PixelFormat::BGRX32
                                .pack_u32(Color::from_argb_u32(argb))
                                .to_le_bytes();
                            let off = dst_row_start + col * 4;
                            dst[off..off + 4].copy_from_slice(&packed);
                        }
                    }
                }
                let Ok(reply) = self.rpc([
                    GPU_OP_PRESENT,
                    rect.x as u64,
                    (rect.y as usize + y_off) as u64,
                    u64::from(rect.w),
                    strip_h as u64,
                    0,
                    0,
                    0,
                ]) else {
                    return false;
                };
                if reply[0] != GPU_STATUS_OK {
                    return false;
                }
                y_off += strip_h;
            }
            true
        }

        fn shutdown_inner(&mut self) {
            if self.endpoint.is_some() {
                let _ = self.rpc([GPU_OP_EXIT, 0, 0, 0, 0, 0, 0, 0]);
            }
            if let Some(mapping) = self.mapping.take() {
                let _ = mapping.unmap();
            }
            if let Some(vmo) = self.vmo.take() {
                let _ = vmo.close();
            }
            if let Some(endpoint) = self.endpoint.take() {
                let _ = endpoint.close();
            }
        }
    }

    impl Drop for VirtioGpuClient {
        fn drop(&mut self) {
            self.shutdown_inner();
        }
    }

    enum GuestSink {
        VirtioGpu(VirtioGpuClient),
        Gop(Framebuffer),
        Headless,
    }

    impl BlitSink for GuestSink {
        fn is_gop(&self) -> bool {
            matches!(self, Self::Gop(_) | Self::VirtioGpu(_))
        }

        fn is_gpu_accel(&self) -> bool {
            matches!(self, Self::VirtioGpu(_))
        }

        fn bpp(&self) -> u8 {
            match self {
                Self::VirtioGpu(_) => 32,
                Self::Gop(fb) => fb.info().bpp,
                Self::Headless => 32,
            }
        }

        fn pitch(&self) -> u32 {
            match self {
                Self::VirtioGpu(gpu) => gpu.stride,
                Self::Gop(fb) => fb.info().pitch,
                Self::Headless => 0,
            }
        }

        fn fb_width(&self) -> u32 {
            match self {
                Self::VirtioGpu(gpu) => gpu.width,
                Self::Gop(fb) => fb.info().width,
                Self::Headless => 0,
            }
        }

        fn fb_height(&self) -> u32 {
            match self {
                Self::VirtioGpu(gpu) => gpu.height,
                Self::Gop(fb) => fb.info().height,
                Self::Headless => 0,
            }
        }

        fn pixel_format(&self) -> PixelFormat {
            match self {
                Self::VirtioGpu(_) => PixelFormat::BGRX32,
                Self::Gop(fb) => {
                    let info = fb.info();
                    PixelFormat {
                        bytes_per_pixel: info.bpp / 8,
                        red_shift: info.red_shift,
                        green_shift: info.green_shift,
                        blue_shift: info.blue_shift,
                    }
                }
                Self::Headless => PixelFormat::BGRX32,
            }
        }

        fn write_row_u32(&mut self, byte_offset: usize, pixels: &[u32]) {
            if let Self::Gop(fb) = self {
                let _ = fb.write_row_u32(byte_offset, pixels);
            }
        }

        fn write_row_bytes(&mut self, byte_offset: usize, bytes: &[u8]) {
            if let Self::Gop(fb) = self {
                let _ = fb.write_row_bytes(byte_offset, bytes);
            }
        }

        fn present_rect(&mut self, rect: Rect, surface: &Surface) -> Option<bool> {
            match self {
                Self::VirtioGpu(gpu) => Some(gpu.present_rect(rect, surface)),
                Self::Gop(_) | Self::Headless => None,
            }
        }

        fn shutdown(&mut self) {
            if let Self::VirtioGpu(gpu) = self {
                gpu.shutdown_inner();
            }
        }
    }

    struct AttachedVmo {
        vmo: Vmo,
        mapping: VmoMapping,
        active_bytes: usize,
    }

    impl AttachedVmo {
        fn detach(self) {
            let _ = self.mapping.unmap();
            let _ = self.vmo.close();
        }

        fn slice_mut(&mut self) -> Option<&mut [u8]> {
            let len = self.active_bytes;
            self.mapping
                .as_mut_slice()
                .and_then(|buf| buf.get_mut(..len))
        }
    }

    fn attach_vmo(slot: &mut Option<AttachedVmo>, handle: u64, vmo_bytes: u64) -> Reply {
        if let Some(old) = slot.take() {
            old.detach();
        }
        let vmo = Vmo::from_handle(handle);
        let Ok(mapping) = vmo.map(true) else {
            let _ = vmo.close();
            return Reply::error(UI_STATUS_INVALID);
        };
        let active_bytes = if vmo_bytes == 0 {
            mapping.len()
        } else {
            let Ok(requested) = usize::try_from(vmo_bytes) else {
                let _ = mapping.unmap();
                let _ = vmo.close();
                return Reply::error(UI_STATUS_BOUNDS);
            };
            if requested > mapping.len() {
                let _ = mapping.unmap();
                let _ = vmo.close();
                return Reply::error(UI_STATUS_BOUNDS);
            }
            requested
        };
        if active_bytes == 0 {
            let _ = mapping.unmap();
            let _ = vmo.close();
            return Reply::error(UI_STATUS_BOUNDS);
        }
        *slot = Some(AttachedVmo {
            vmo,
            mapping,
            active_bytes,
        });
        Reply::attached(active_bytes as u64)
    }

    fn send_reply(
        endpoint: &Endpoint,
        correlation: u64,
        reply: Reply,
    ) -> Result<(), rustic_sdk::Error> {
        let message = Message::new(correlation, &reply.encode())?;
        loop {
            match endpoint.send(&message) {
                Ok(()) => return Ok(()),
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                    sdk_runtime::wait_set(&[endpoint.token()], 2)
                        .map_err(|_| rustic_sdk::Error::Protocol)?;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Ring-3 entry point for `compositor`.
    ///
    /// Bootstrap arguments:
    /// - `client_ep`: IPC endpoint connected to `rbus-broker`
    /// - `expected_pid`: kernel PID of `rbus-broker` (`0` disables sender pinning)
    /// - `packed_driver_eps`: low 32 bits = optional private IPC endpoint connected to input driver
    ///   (`0` if absent); high 32 bits = optional private IPC endpoint connected to `virtio-gpu-drv`
    ///   (`0` to use UEFI GOP / headless)
    pub fn run(client_ep: u64, expected_pid: u64, packed_driver_eps: u64) -> u64 {
        let input_ep = packed_driver_eps & 0xFFFF_FFFF;
        let gpu_ep = packed_driver_eps >> 32;
        if client_ep == 0 {
            if input_ep != 0 {
                let _ = Endpoint::from_bootstrap(input_ep).close();
            }
            if gpu_ep != 0 {
                let _ = Endpoint::from_bootstrap(gpu_ep).close();
            }
            return 1;
        }
        let client = Endpoint::from_bootstrap(client_ep);
        let (width, height, sink) = if gpu_ep != 0
            && let Some(gpu) = VirtioGpuClient::open(gpu_ep)
        {
            (
                gpu.width.min(MAX_DESKTOP_WIDTH),
                gpu.height.min(MAX_DESKTOP_HEIGHT),
                GuestSink::VirtioGpu(gpu),
            )
        } else {
            match Framebuffer::open() {
                Ok(fb) => {
                    let info = fb.info();
                    (
                        info.width.min(MAX_DESKTOP_WIDTH),
                        info.height.min(MAX_DESKTOP_HEIGHT),
                        GuestSink::Gop(fb),
                    )
                }
                Err(_) => (640, 480, GuestSink::Headless),
            }
        };

        let mut service = CompositorService::new(width, height, sink);
        let mut input_client = if input_ep != 0 {
            let mut drv = InputClient::new(Endpoint::from_bootstrap(input_ep));
            if let Some(dev_count) = drv.info() {
                service.set_input_devices(dev_count);
                Some(drv)
            } else {
                let _ = drv.endpoint.close();
                None
            }
        } else {
            None
        };
        let mut vmo_state: Option<AttachedVmo> = None;

        loop {
            let mut input_dead = false;
            let mut got_input = false;
            if let Some(ref mut input) = input_client {
                for _ in 0..8 {
                    match input.poll() {
                        Ok((0, _)) => break,
                        Ok((count, packed)) => {
                            got_input = true;
                            for &raw in &packed[..count] {
                                let ev_type = (raw & 0xffff) as u16;
                                let code = ((raw >> 16) & 0xffff) as u16;
                                let value = (raw >> 32) as u32;
                                service.handle_raw_evdev_deferred(ev_type, code, value);
                            }
                            if count < 6 {
                                break;
                            }
                        }
                        Err(()) => {
                            input_dead = true;
                            break;
                        }
                    }
                }
            }
            if got_input {
                service.render_and_blit();
            }
            if input_dead && let Some(dead) = input_client.take() {
                let _ = dead.endpoint.close();
            }

            let msg = match client.receive() {
                Ok(message) => message,
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                    let wait_ticks = if input_client.is_some() {
                        INPUT_WAIT_TICKS
                    } else {
                        IDLE_WAIT_TICKS
                    };
                    if sdk_runtime::wait_set(&[client.token()], wait_ticks).is_ok() {
                        continue;
                    }
                    break;
                }
                Err(_) => break,
            };

            let correlation = msg.correlation();
            if expected_pid != 0 && msg.sender() != expected_pid {
                if send_reply(&client, correlation, Reply::error(UI_STATUS_UNAUTHORIZED)).is_err() {
                    break;
                }
                continue;
            }

            let request = match Request::decode(msg.payload()) {
                Ok(req) => req,
                Err(_) => {
                    if send_reply(&client, correlation, Reply::error(UI_STATUS_INVALID)).is_err() {
                        break;
                    }
                    continue;
                }
            };

            match request {
                Request::AttachVmo { handle, bytes } => {
                    let reply = attach_vmo(&mut vmo_state, handle, bytes);
                    if send_reply(&client, correlation, reply).is_err() {
                        break;
                    }
                }
                Request::Exit => {
                    if let Some(input) = input_client.take() {
                        input.shutdown();
                    }
                    service.shutdown_sink();
                    let _ = send_reply(&client, correlation, Reply::ok());
                    break;
                }
                other => {
                    let vmo_slice = vmo_state.as_mut().and_then(AttachedVmo::slice_mut);
                    let reply = service.dispatch(other, vmo_slice);
                    if send_reply(&client, correlation, reply).is_err() {
                        break;
                    }
                }
            }
        }

        if let Some(input) = input_client.take() {
            input.shutdown();
        }
        service.shutdown_sink();
        if let Some(attached) = vmo_state.take() {
            attached.detach();
        }
        drop(service);
        let _ = client.close();
        0
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::run;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{UI_STATUS_OK, decode_action_payload, encode_action_payload, encode_scene};
    use alloc::vec;
    use rustic_ui::{Role, SemanticNode};

    struct MockGopSink {
        width: u32,
        height: u32,
        pitch: u32,
        buf: Vec<u8>,
        row_writes: usize,
    }

    impl MockGopSink {
        fn new(width: u32, height: u32) -> Self {
            let pitch = width * 4;
            Self {
                width,
                height,
                pitch,
                buf: vec![0u8; (pitch * height) as usize],
                row_writes: 0,
            }
        }
    }

    impl BlitSink for MockGopSink {
        fn is_gop(&self) -> bool {
            true
        }

        fn bpp(&self) -> u8 {
            32
        }

        fn pitch(&self) -> u32 {
            self.pitch
        }

        fn fb_width(&self) -> u32 {
            self.width
        }

        fn fb_height(&self) -> u32 {
            self.height
        }

        fn pixel_format(&self) -> PixelFormat {
            PixelFormat::BGRX32
        }

        fn write_row_u32(&mut self, byte_offset: usize, pixels: &[u32]) {
            self.row_writes += 1;
            for (i, &px) in pixels.iter().enumerate() {
                let off = byte_offset + i * 4;
                self.buf[off..off + 4].copy_from_slice(&px.to_le_bytes());
            }
        }

        fn write_row_bytes(&mut self, byte_offset: usize, bytes: &[u8]) {
            self.row_writes += 1;
            self.buf[byte_offset..byte_offset + bytes.len()].copy_from_slice(bytes);
        }
    }

    #[test]
    fn full_compositor_lifecycle_w2_unicode_owner_isolation_events_and_capture() {
        let mut svc = CompositorService::new(640, 480, MockGopSink::new(640, 480));
        let mut vmo = vec![0u8; 131_072];

        // Initial desktop frame was blitted once onto GOP.
        let info = svc.dispatch(Request::Info, Some(&mut vmo));
        assert_eq!(info.status, UI_STATUS_OK);
        assert_eq!(
            (info.w1, info.w2, info.w3, info.w4, info.w5, info.w6),
            (640, 480, 32, 1, 0, 1)
        );
        assert!(svc.sink().row_writes > 0);
        assert!(svc.sink().buf.iter().any(|&b| b != 0));

        // Open window 1 owned by PID 10.
        let title1 = b"Browser Tab";
        vmo[..title1.len()].copy_from_slice(title1);
        let open1 = svc.dispatch(
            Request::OpenWindow {
                owner_pid: 10,
                title_offset: 0,
                title_len: title1.len() as u64,
                bounds: Rect::new(20, 20, 360, 260),
            },
            Some(&mut vmo),
        );
        assert_eq!(open1.status, UI_STATUS_OK);
        let w1 = open1.w1 as u32;
        assert_eq!(w1, 1);

        // Cross-owner PID 20 cannot set_scene, poll_event, or close PID 10's window.
        let mut root = SemanticNode::new(0, Role::Window, "Browser Tab", Rect::new(0, 0, 356, 232));
        root.children = vec![1, 2];
        let mut heading = SemanticNode::new(1, Role::Heading, "Heading", Rect::new(8, 8, 300, 20));
        heading.text = String::from("España áéíóúüñ ¡¿ Ελληνικά Ωμέγα 日本語 中文 漢字 世界");
        let mut btn = SemanticNode::new(2, Role::Button, "Increment", Rect::new(8, 40, 100, 28));
        btn.text = String::from("Inc");
        btn.actions = vec![String::from("click")];
        let cmds = vec![
            SceneCmd::FillRect {
                x: 0,
                y: 0,
                w: 356,
                h: 232,
                color: 0xFFFF_FFFF,
            },
            SceneCmd::Border {
                x: 8,
                y: 40,
                w: 100,
                h: 28,
                color: 0xFF25_568A,
            },
            SceneCmd::Text {
                x: 8,
                y: 8,
                color: 0xFF18_1818,
                text: heading.text.clone(),
            },
            SceneCmd::Image {
                x: 120,
                y: 40,
                w: 2,
                h: 2,
                argb: vec![0xFFFF_0000, 0xFF00_FF00, 0xFF00_00FF, 0xFF00_0000],
            },
        ];
        let scene_bytes = encode_scene(&[root, heading, btn], &cmds).unwrap();
        vmo[..scene_bytes.len()].copy_from_slice(&scene_bytes);

        let denied_scene = svc.dispatch(
            Request::SetScene {
                window_id: w1,
                caller_pid: 20,
                is_admin: false,
                in_offset: 0,
                in_len: scene_bytes.len() as u64,
            },
            Some(&mut vmo),
        );
        assert_eq!(denied_scene.status, UI_STATUS_UNAUTHORIZED);

        let denied_poll = svc.dispatch(
            Request::PollEvent {
                window_id: w1,
                caller_pid: 20,
                is_admin: false,
                out_offset: 65_536,
                out_cap: 65_536,
            },
            Some(&mut vmo),
        );
        assert_eq!(denied_poll.status, UI_STATUS_UNAUTHORIZED);

        let denied_close = svc.dispatch(
            Request::CloseWindow {
                window_id: w1,
                caller_pid: 20,
                is_admin: false,
            },
            Some(&mut vmo),
        );
        assert_eq!(denied_close.status, UI_STATUS_UNAUTHORIZED);

        // Owner PID 10 sets scene -> W2 zero replacement glyphs and blits incremented.
        let ok_scene = svc.dispatch(
            Request::SetScene {
                window_id: w1,
                caller_pid: 10,
                is_admin: false,
                in_offset: 0,
                in_len: scene_bytes.len() as u64,
            },
            Some(&mut vmo),
        );
        assert_eq!(ok_scene.status, UI_STATUS_OK);
        assert_eq!(
            ok_scene.w1, 0,
            "W2 Unicode text must produce zero U+FFFD replacements"
        );
        assert!(ok_scene.w2 >= 3);

        // Dispatch click on button node 2 and synthetic close on node 0.
        let click_bytes = encode_action_payload("click", "").unwrap();
        vmo[..click_bytes.len()].copy_from_slice(&click_bytes);
        let act1 = svc.dispatch(
            Request::DispatchAction {
                window_id: w1,
                node_id: 2,
                in_offset: 0,
                in_len: click_bytes.len() as u64,
            },
            Some(&mut vmo),
        );
        assert_eq!(act1.status, UI_STATUS_OK);
        assert_eq!(act1.w1, 1);

        let close_bytes = encode_action_payload("close", "").unwrap();
        vmo[..close_bytes.len()].copy_from_slice(&close_bytes);
        let act2 = svc.dispatch(
            Request::DispatchAction {
                window_id: w1,
                node_id: 0,
                in_offset: 0,
                in_len: close_bytes.len() as u64,
            },
            Some(&mut vmo),
        );
        assert_eq!(act2.status, UI_STATUS_OK);
        assert_eq!(act2.w1, 2);

        // Owner polls both events in FIFO order, then empty.
        let p1 = svc.dispatch(
            Request::PollEvent {
                window_id: w1,
                caller_pid: 10,
                is_admin: false,
                out_offset: 65_536,
                out_cap: 65_536,
            },
            Some(&mut vmo),
        );
        assert_eq!((p1.status, p1.w1, p1.w2), (UI_STATUS_OK, 1, 2));
        assert_eq!(
            decode_action_payload(&vmo[65_536..65_536 + p1.w3 as usize]),
            Ok((String::from("click"), String::new()))
        );

        let p2 = svc.dispatch(
            Request::PollEvent {
                window_id: w1,
                caller_pid: 10,
                is_admin: false,
                out_offset: 65_536,
                out_cap: 65_536,
            },
            Some(&mut vmo),
        );
        assert_eq!((p2.status, p2.w1, p2.w2), (UI_STATUS_OK, 1, 0));
        assert_eq!(
            decode_action_payload(&vmo[65_536..65_536 + p2.w3 as usize]),
            Ok((String::from("close"), String::new()))
        );

        let p3 = svc.dispatch(
            Request::PollEvent {
                window_id: w1,
                caller_pid: 10,
                is_admin: false,
                out_offset: 65_536,
                out_cap: 65_536,
            },
            Some(&mut vmo),
        );
        assert_eq!((p3.status, p3.w1), (UI_STATUS_OK, 0));

        // Authorized bounded capture succeeds with non-background pixels & >= 3 distinct colors.
        let cap_ok = svc.dispatch(
            Request::Capture {
                window_id: w1,
                auth_rect: Rect::new(20, 20, 360, 260),
                req_rect: Rect::new(22, 46, 200, 120),
            },
            Some(&mut vmo),
        );
        assert_eq!(cap_ok.status, UI_STATUS_OK);
        assert_ne!(cap_ok.w1, 0);
        assert!(cap_ok.w2 > 0);
        assert!(cap_ok.w3 >= 3);
        assert_eq!((cap_ok.w4, cap_ok.w5), (200, 120));

        // Capture exceeding authorized bounds or window bounds is refused cleanly.
        let cap_unauth = svc.dispatch(
            Request::Capture {
                window_id: w1,
                auth_rect: Rect::new(20, 20, 100, 100),
                req_rect: Rect::new(20, 20, 200, 100),
            },
            Some(&mut vmo),
        );
        assert_eq!(cap_unauth.status, UI_STATUS_UNAUTHORIZED);

        let cap_oob = svc.dispatch(
            Request::Capture {
                window_id: w1,
                auth_rect: Rect::new(20, 20, 360, 260),
                req_rect: Rect::new(20, 20, 0, 100),
            },
            Some(&mut vmo),
        );
        assert_eq!(cap_oob.status, UI_STATUS_OUT_OF_BOUNDS);

        // Admin can close window 1 cleanly.
        let closed = svc.dispatch(
            Request::CloseWindow {
                window_id: w1,
                caller_pid: 2,
                is_admin: true,
            },
            Some(&mut vmo),
        );
        assert_eq!(closed.status, UI_STATUS_OK);
        assert!(svc.desktop().list_windows().is_empty());
    }

    #[test]
    fn evdev_abs_batching_cursor_op_and_close_button_post_close_poll() {
        use rustic_ui::{BTN_LEFT, EV_KEY};

        let mut svc = CompositorService::new(640, 480, MockGopSink::new(640, 480));
        svc.set_input_devices(2);
        let mut vmo = vec![0u8; 131_072];

        // Open a window owned by PID 10.
        let title = b"Term";
        vmo[..title.len()].copy_from_slice(title);
        let open = svc.dispatch(
            Request::OpenWindow {
                owner_pid: 10,
                title_offset: 0,
                title_len: title.len() as u64,
                bounds: Rect::new(40, 40, 260, 180),
            },
            Some(&mut vmo),
        );
        assert_eq!(open.status, UI_STATUS_OK);
        let win_id = open.w1 as u32;

        // Compute normalized EV_ABS coordinates targeting the `[X]` close button center.
        let close_rect = WindowChrome::close_button_rect(Rect::new(40, 40, 260, 180));
        let target_x = close_rect.x + (close_rect.w as i32) / 2;
        let target_y = close_rect.y + (close_rect.h as i32) / 2;
        let x_norm = (target_x as u64 * u64::from(ABS_MAX)).div_ceil(639) as u32;
        let y_norm = (target_y as u64 * u64::from(ABS_MAX)).div_ceil(479) as u32;

        // Send ABS_X + ABS_Y + EV_SYN: cursor jumps directly to target with 1 render pass.
        svc.handle_raw_evdev(EV_ABS, ABS_X, x_norm);
        assert!(!svc.desktop().pointer().visible);
        svc.handle_raw_evdev(EV_ABS, ABS_Y, y_norm);
        assert!(!svc.desktop().pointer().visible);
        svc.handle_raw_evdev(EV_SYN, 0, 0);

        let cur = svc.dispatch(Request::Cursor, Some(&mut vmo));
        assert_eq!(cur.status, UI_STATUS_OK);
        assert!(close_rect.contains_point(cur.w1 as i32, cur.w2 as i32));
        assert_eq!(cur.w3, 0b10); // visible=true, left_down=false
        assert_eq!(cur.w4, 2);
        assert_eq!(cur.w5, 3);

        // Press left button -> closes window immediately and stages one "close" event for PID 10.
        svc.handle_raw_evdev(EV_KEY, BTN_LEFT, 1);
        svc.handle_raw_evdev(EV_SYN, 0, 0);
        assert!(svc.desktop().window(win_id).is_none());

        let cur_down = svc.dispatch(Request::Cursor, Some(&mut vmo));
        assert_eq!(cur_down.w3, 0b11); // visible=true, left_down=true
        assert_eq!(cur_down.w5, 5);

        // Cross-owner PID 20 is still denied polling the staged close event!
        let denied = svc.dispatch(
            Request::PollEvent {
                window_id: win_id,
                caller_pid: 20,
                is_admin: false,
                out_offset: 65_536,
                out_cap: 65_536,
            },
            Some(&mut vmo),
        );
        assert_eq!(denied.status, UI_STATUS_UNAUTHORIZED);

        // Owner PID 10 polls the staged close event ONCE, then subsequent poll returns NOT_FOUND.
        let closed_ev = svc.dispatch(
            Request::PollEvent {
                window_id: win_id,
                caller_pid: 10,
                is_admin: false,
                out_offset: 65_536,
                out_cap: 65_536,
            },
            Some(&mut vmo),
        );
        assert_eq!(
            (closed_ev.status, closed_ev.w1, closed_ev.w2),
            (UI_STATUS_OK, 1, 0)
        );
        assert_eq!(
            decode_action_payload(&vmo[65_536..65_536 + closed_ev.w3 as usize]),
            Ok((String::from("close"), String::new()))
        );

        let after = svc.dispatch(
            Request::PollEvent {
                window_id: win_id,
                caller_pid: 10,
                is_admin: false,
                out_offset: 65_536,
                out_cap: 65_536,
            },
            Some(&mut vmo),
        );
        assert_eq!(after.status, UI_STATUS_NOT_FOUND);
    }

    #[test]
    fn resize_window_op_queues_resize_event_and_poll_launch_drains_fifo() {
        use rustic_ui::{BTN_LEFT, EV_KEY};

        let mut svc = CompositorService::new(640, 480, MockGopSink::new(640, 480));
        let mut vmo = vec![0u8; 131_072];

        // Open a window owned by PID 12.
        let title = b"Files";
        vmo[..title.len()].copy_from_slice(title);
        let open = svc.dispatch(
            Request::OpenWindow {
                owner_pid: 12,
                title_offset: 0,
                title_len: title.len() as u64,
                bounds: Rect::new(40, 40, 260, 180),
            },
            Some(&mut vmo),
        );
        assert_eq!(open.status, UI_STATUS_OK);
        let win_id = open.w1 as u32;
        let blits_before = svc.blits();

        // UI_OP_RESIZE_WINDOW updates bounds, re-blits, and queues a "resize" client-size event.
        let resized = svc.dispatch(
            Request::ResizeWindow {
                window_id: win_id,
                w: 340,
                h: 220,
            },
            Some(&mut vmo),
        );
        assert_eq!(
            (resized.status, resized.w1, resized.w2),
            (UI_STATUS_OK, 340, 220)
        );
        assert!(svc.blits() > blits_before);
        let win = svc.desktop().window(win_id).unwrap();
        assert_eq!(win.bounds, Rect::new(40, 40, 340, 220));
        let expected_client = win.client_rect();

        let ev = svc.dispatch(
            Request::PollEvent {
                window_id: win_id,
                caller_pid: 12,
                is_admin: false,
                out_offset: 65_536,
                out_cap: 65_536,
            },
            Some(&mut vmo),
        );
        assert_eq!((ev.status, ev.w1, ev.w2), (UI_STATUS_OK, 1, 0));
        assert_eq!(
            decode_action_payload(&vmo[65_536..65_536 + ev.w3 as usize]),
            Ok((
                String::from("resize"),
                format!("{}x{}", expected_client.w, expected_client.h)
            ))
        );

        // Resizing a missing window returns NOT_FOUND.
        let missing = svc.dispatch(
            Request::ResizeWindow {
                window_id: 99,
                w: 300,
                h: 200,
            },
            Some(&mut vmo),
        );
        assert_eq!(missing.status, UI_STATUS_NOT_FOUND);

        // UI_OP_POLL_LAUNCH returns empty when no taskbar launcher button was clicked.
        let empty = svc.dispatch(
            Request::PollLaunch {
                out_offset: 65_536,
                out_cap: 65_536,
            },
            Some(&mut vmo),
        );
        assert_eq!((empty.status, empty.w1, empty.w2), (UI_STATUS_OK, 0, 0));

        // Click "files" (x=196, y=468) then "browser" (x=125, y=468) on 640x480 taskbar.
        for (px, py) in [(196u64, 468u64), (125u64, 468u64)] {
            let x_norm = (px * u64::from(ABS_MAX)).div_ceil(639) as u32;
            let y_norm = (py * u64::from(ABS_MAX)).div_ceil(479) as u32;
            svc.handle_raw_evdev(EV_ABS, ABS_X, x_norm);
            svc.handle_raw_evdev(EV_ABS, ABS_Y, y_norm);
            svc.handle_raw_evdev(EV_SYN, 0, 0);
            svc.handle_raw_evdev(EV_KEY, BTN_LEFT, 1);
            svc.handle_raw_evdev(EV_SYN, 0, 0);
            svc.handle_raw_evdev(EV_KEY, BTN_LEFT, 0);
            svc.handle_raw_evdev(EV_SYN, 0, 0);
        }

        // Undersized out_cap returns BOUNDS without dropping the queued launch!
        let too_small = svc.dispatch(
            Request::PollLaunch {
                out_offset: 65_536,
                out_cap: 2,
            },
            Some(&mut vmo),
        );
        assert_eq!(too_small.status, UI_STATUS_BOUNDS);

        // FIFO drain yields "files", then "browser", then empty.
        let first = svc.dispatch(
            Request::PollLaunch {
                out_offset: 65_536,
                out_cap: 65_536,
            },
            Some(&mut vmo),
        );
        assert_eq!((first.status, first.w1, first.w2), (UI_STATUS_OK, 5, 1));
        assert_eq!(&vmo[65_536..65_536 + first.w1 as usize], b"files");

        let second = svc.dispatch(
            Request::PollLaunch {
                out_offset: 65_536,
                out_cap: 65_536,
            },
            Some(&mut vmo),
        );
        assert_eq!((second.status, second.w1, second.w2), (UI_STATUS_OK, 7, 1));
        assert_eq!(&vmo[65_536..65_536 + second.w1 as usize], b"browser");

        let drained = svc.dispatch(
            Request::PollLaunch {
                out_offset: 65_536,
                out_cap: 65_536,
            },
            Some(&mut vmo),
        );
        assert_eq!(
            (drained.status, drained.w1, drained.w2),
            (UI_STATUS_OK, 0, 0)
        );
    }

    #[test]
    fn present_surface_updates_pixels_preserves_semantic_tree_and_enforces_owner() {
        let mut svc = CompositorService::new(640, 480, MockGopSink::new(640, 480));
        let mut vmo = vec![0u8; 131_072];

        let title = b"WebRender";
        vmo[..title.len()].copy_from_slice(title);
        let open = svc.dispatch(
            Request::OpenWindow {
                owner_pid: 10,
                title_offset: 0,
                title_len: title.len() as u64,
                bounds: Rect::new(20, 20, 300, 200),
            },
            Some(&mut vmo),
        );
        assert_eq!(open.status, UI_STATUS_OK);
        let win_id = open.w1 as u32;

        // Seed a semantic tree + initial solid scene so we can prove PresentSurface preserves the tree.
        let mut root = SemanticNode::new(0, Role::Window, "WebRender", Rect::new(0, 0, 296, 172));
        root.children = vec![1];
        let mut btn = SemanticNode::new(1, Role::Button, "Submit", Rect::new(8, 8, 80, 24));
        btn.actions = vec![String::from("click")];
        let scene_bytes = encode_scene(
            &[root, btn],
            &[SceneCmd::FillRect {
                x: 0,
                y: 0,
                w: 296,
                h: 172,
                color: 0xFF10_2030,
            }],
        )
        .unwrap();
        vmo[..scene_bytes.len()].copy_from_slice(&scene_bytes);
        let scene_ok = svc.dispatch(
            Request::SetScene {
                window_id: win_id,
                caller_pid: 10,
                is_admin: false,
                in_offset: 0,
                in_len: scene_bytes.len() as u64,
            },
            Some(&mut vmo),
        );
        assert_eq!(scene_ok.status, UI_STATUS_OK);

        let cap_before = svc.dispatch(
            Request::Capture {
                window_id: win_id,
                auth_rect: Rect::new(20, 20, 300, 200),
                req_rect: Rect::new(22, 46, 64, 48),
            },
            Some(&mut vmo),
        );
        assert_eq!(cap_before.status, UI_STATUS_OK);

        // Write a 64x48 4-quadrant multi-color ARGB surface into the VMO (12,288 bytes).
        let (w, h) = (64u32, 48u32);
        let mut raw_pixels = Vec::with_capacity((w * h * 4) as usize);
        for y in 0..h {
            for x in 0..w {
                let px: u32 = match (x < w / 2, y < h / 2) {
                    (true, true) => 0xFFE5_3935,
                    (false, true) => 0xFF43_A047,
                    (true, false) => 0xFF1E_88E5,
                    (false, false) => 0xFFFDD835,
                };
                raw_pixels.extend_from_slice(&px.to_le_bytes());
            }
        }
        vmo[..raw_pixels.len()].copy_from_slice(&raw_pixels);

        // Cross-owner PID 20 is strictly denied.
        let denied = svc.dispatch(
            Request::PresentSurface {
                window_id: win_id,
                caller_pid: 20,
                is_admin: false,
                in_offset: 0,
                in_len: raw_pixels.len() as u64,
                width: w,
                height: h,
                stride_pixels: w,
                scale: 0,
            },
            Some(&mut vmo),
        );
        assert_eq!(denied.status, UI_STATUS_UNAUTHORIZED);

        // Truncated buffer is strictly rejected with BOUNDS.
        let truncated = svc.dispatch(
            Request::PresentSurface {
                window_id: win_id,
                caller_pid: 10,
                is_admin: false,
                in_offset: 0,
                in_len: (raw_pixels.len() - 4) as u64,
                width: w,
                height: h,
                stride_pixels: w,
                scale: 0,
            },
            Some(&mut vmo),
        );
        assert_eq!(truncated.status, UI_STATUS_BOUNDS);

        // Owner PID 10 succeeds: blits advance, capture hash changes with >= 4 colors, tree intact!
        let blits_before = svc.blits();
        let presented = svc.dispatch(
            Request::PresentSurface {
                window_id: win_id,
                caller_pid: 10,
                is_admin: false,
                in_offset: 0,
                in_len: raw_pixels.len() as u64,
                width: w,
                height: h,
                stride_pixels: 0,
                scale: 0,
            },
            Some(&mut vmo),
        );
        assert_eq!(presented.status, UI_STATUS_OK);
        assert_eq!(presented.w1, u64::from(w * h));
        assert!(presented.w2 > blits_before);

        let cap_after = svc.dispatch(
            Request::Capture {
                window_id: win_id,
                auth_rect: Rect::new(20, 20, 300, 200),
                req_rect: Rect::new(22, 46, 64, 48),
            },
            Some(&mut vmo),
        );
        assert_eq!(cap_after.status, UI_STATUS_OK);
        assert_ne!(cap_after.w1, cap_before.w1);
        assert!(cap_after.w3 >= 4);

        // Semantic tree was preserved untouched (Submit button still present and actionable).
        let tree = svc.desktop().window(win_id).unwrap().tree.get(1).unwrap();
        assert_eq!(tree.name, "Submit");
    }

    #[test]
    fn set_scene_preserves_inflight_text_input_while_set_value_events_queued() {
        let mut svc = CompositorService::new(640, 480, MockGopSink::new(640, 480));
        let mut vmo = vec![0u8; 64 * 1024];

        let title = b"InputRace";
        vmo[..title.len()].copy_from_slice(title);
        let open = svc.dispatch(
            Request::OpenWindow {
                owner_pid: 42,
                title_offset: 0,
                title_len: title.len() as u64,
                bounds: Rect::new(20, 20, 360, 200),
            },
            Some(&mut vmo),
        );
        assert_eq!(open.status, UI_STATUS_OK);
        let win_id = open.w1 as u32;

        let make_scene = |val: &str| {
            let mut root =
                SemanticNode::new(0, Role::Window, "InputRace", Rect::new(0, 0, 356, 172));
            root.children = vec![10];
            let mut input =
                SemanticNode::new(10, Role::TextInput, "Field", Rect::new(10, 10, 200, 28));
            input.focused = true;
            input.value = String::from(val);
            input.actions = vec![String::from("focus"), String::from("set_value")];
            encode_scene(&[root, input], &[]).unwrap()
        };

        let s0 = make_scene("");
        vmo[..s0.len()].copy_from_slice(&s0);
        assert_eq!(
            svc.dispatch(
                Request::SetScene {
                    window_id: win_id,
                    caller_pid: 42,
                    is_admin: false,
                    in_offset: 0,
                    in_len: s0.len() as u64,
                },
                Some(&mut vmo),
            )
            .status,
            UI_STATUS_OK
        );

        // User types "hi" rapidly via hardware evdev (EV_KEY=1, KEY_H=35, KEY_I=23).
        svc.handle_raw_evdev(rustic_ui::EV_KEY, 35, 1);
        svc.handle_raw_evdev(rustic_ui::EV_KEY, 35, 0);
        svc.handle_raw_evdev(rustic_ui::EV_KEY, 23, 1);
        svc.handle_raw_evdev(rustic_ui::EV_KEY, 23, 0);

        // App consumes only the first event ("h") and pushes a stale set_scene("h")
        // while "hi" is still queued in `self.events`.
        let p1 = svc.dispatch(
            Request::PollEvent {
                window_id: win_id,
                caller_pid: 42,
                is_admin: false,
                out_offset: 0,
                out_cap: 1024,
            },
            Some(&mut vmo),
        );
        assert_eq!(p1.status, UI_STATUS_OK);
        assert_eq!(p1.w1, 1);

        let s1 = make_scene("h");
        vmo[..s1.len()].copy_from_slice(&s1);
        assert_eq!(
            svc.dispatch(
                Request::SetScene {
                    window_id: win_id,
                    caller_pid: 42,
                    is_admin: false,
                    in_offset: 0,
                    in_len: s1.len() as u64,
                },
                Some(&mut vmo),
            )
            .status,
            UI_STATUS_OK
        );

        // User types 'a' (KEY_A=30) before app drains "hi": must become "hia", NOT "ha"!
        svc.handle_raw_evdev(rustic_ui::EV_KEY, 30, 1);
        svc.handle_raw_evdev(rustic_ui::EV_KEY, 30, 0);

        let cur_val = &svc
            .desktop()
            .window(win_id)
            .unwrap()
            .tree
            .get(10)
            .unwrap()
            .value;
        assert_eq!(cur_val, "hia");

        // Once app drains all queued events, an explicit set_scene("") clears normally.
        loop {
            let p = svc.dispatch(
                Request::PollEvent {
                    window_id: win_id,
                    caller_pid: 42,
                    is_admin: false,
                    out_offset: 0,
                    out_cap: 1024,
                },
                Some(&mut vmo),
            );
            if p.w1 == 0 {
                break;
            }
        }
        let s_clear = make_scene("");
        vmo[..s_clear.len()].copy_from_slice(&s_clear);
        assert_eq!(
            svc.dispatch(
                Request::SetScene {
                    window_id: win_id,
                    caller_pid: 42,
                    is_admin: false,
                    in_offset: 0,
                    in_len: s_clear.len() as u64,
                },
                Some(&mut vmo),
            )
            .status,
            UI_STATUS_OK
        );
        assert_eq!(
            svc.desktop()
                .window(win_id)
                .unwrap()
                .tree
                .get(10)
                .unwrap()
                .value,
            ""
        );

        // Focus-stealing regression: clicking field 11 queues `focus(11)`; a stale `set_scene`
        // still marking field 10 focused must NOT pull focus back to field 10 while `focus(11)`
        // is unconsumed in `self.events`.
        let make_two_fields = |focused_id: u32, v10: &str, v11: &str| {
            let mut root =
                SemanticNode::new(0, Role::Window, "InputRace", Rect::new(0, 0, 356, 172));
            root.children = vec![10, 11];
            let mut f10 =
                SemanticNode::new(10, Role::TextInput, "User", Rect::new(10, 10, 200, 28));
            f10.focused = focused_id == 10;
            f10.value = String::from(v10);
            f10.actions = vec![String::from("focus"), String::from("set_value")];
            let mut f11 =
                SemanticNode::new(11, Role::TextInput, "Pass", Rect::new(10, 50, 200, 28));
            f11.focused = focused_id == 11;
            f11.value = String::from(v11);
            f11.actions = vec![String::from("focus"), String::from("set_value")];
            encode_scene(&[root, f10, f11], &[]).unwrap()
        };
        let s_two = make_two_fields(10, "alice", "");
        vmo[..s_two.len()].copy_from_slice(&s_two);
        assert_eq!(
            svc.dispatch(
                Request::SetScene {
                    window_id: win_id,
                    caller_pid: 42,
                    is_admin: false,
                    in_offset: 0,
                    in_len: s_two.len() as u64,
                },
                Some(&mut vmo),
            )
            .status,
            UI_STATUS_OK
        );
        // Dispatch focus to field 11 (simulating mouse click on password input).
        let focus_bytes = encode_action_payload("focus", "").unwrap();
        vmo[..focus_bytes.len()].copy_from_slice(&focus_bytes);
        let _ = svc.dispatch(
            Request::DispatchAction {
                window_id: win_id,
                node_id: 11,
                in_offset: 0,
                in_len: focus_bytes.len() as u64,
            },
            Some(&mut vmo),
        );
        // Stale set_scene arrives still marking field 10 focused before app polls `focus(11)`.
        let s_stale = make_two_fields(10, "alice", "");
        vmo[..s_stale.len()].copy_from_slice(&s_stale);
        assert_eq!(
            svc.dispatch(
                Request::SetScene {
                    window_id: win_id,
                    caller_pid: 42,
                    is_admin: false,
                    in_offset: 0,
                    in_len: s_stale.len() as u64,
                },
                Some(&mut vmo),
            )
            .status,
            UI_STATUS_OK
        );
        // Typing 'a' MUST go to field 11 ("Pass"), NEVER back into field 10 ("User")!
        svc.handle_raw_evdev(rustic_ui::EV_KEY, 30, 1);
        svc.handle_raw_evdev(rustic_ui::EV_KEY, 30, 0);
        let win = svc.desktop().window(win_id).unwrap();
        assert_eq!(win.tree.focused_node(), Some(11));
        assert_eq!(win.tree.get(10).unwrap().value, "alice");
        assert_eq!(win.tree.get(11).unwrap().value, "a");

        // Same focus-preservation guarantee when a raw mouse click queues `click(10)` and a stale
        // `set_scene` still marking field 11 focused arrives before the app consumes `click(10)`.
        loop {
            let p = svc.dispatch(
                Request::PollEvent {
                    window_id: win_id,
                    caller_pid: 42,
                    is_admin: false,
                    out_offset: 0,
                    out_cap: 1024,
                },
                Some(&mut vmo),
            );
            if p.w1 == 0 {
                break;
            }
        }
        // Raw hardware mouse click inside field 10 at (42, 66) queues `click(10)` and focuses 10.
        svc.handle_raw_evdev_deferred(EV_ABS, ABS_X, (42 * u32::from(ABS_MAX)) / 639);
        svc.handle_raw_evdev_deferred(EV_ABS, ABS_Y, (66 * u32::from(ABS_MAX)) / 479);
        svc.handle_raw_evdev(EV_SYN, 0, 0);
        svc.handle_raw_evdev(rustic_ui::EV_KEY, 0x110, 1);
        svc.handle_raw_evdev(rustic_ui::EV_KEY, 0x110, 0);
        let s_stale_11 = make_two_fields(11, "alice", "a");
        vmo[..s_stale_11.len()].copy_from_slice(&s_stale_11);
        assert_eq!(
            svc.dispatch(
                Request::SetScene {
                    window_id: win_id,
                    caller_pid: 42,
                    is_admin: false,
                    in_offset: 0,
                    in_len: s_stale_11.len() as u64,
                },
                Some(&mut vmo),
            )
            .status,
            UI_STATUS_OK
        );
        let win_after_click = svc.desktop().window(win_id).unwrap();
        assert_eq!(win_after_click.tree.focused_node(), Some(10));
    }

    struct MockVirtioGpuSink {
        width: u32,
        height: u32,
        presented: Vec<Rect>,
        row_writes: usize,
        shut_down: bool,
    }

    impl MockVirtioGpuSink {
        fn new(width: u32, height: u32) -> Self {
            Self {
                width,
                height,
                presented: Vec::new(),
                row_writes: 0,
                shut_down: false,
            }
        }
    }

    impl BlitSink for MockVirtioGpuSink {
        fn is_gop(&self) -> bool {
            true
        }

        fn is_gpu_accel(&self) -> bool {
            true
        }

        fn bpp(&self) -> u8 {
            32
        }

        fn pitch(&self) -> u32 {
            self.width * 4
        }

        fn fb_width(&self) -> u32 {
            self.width
        }

        fn fb_height(&self) -> u32 {
            self.height
        }

        fn pixel_format(&self) -> PixelFormat {
            PixelFormat::BGRX32
        }

        fn write_row_u32(&mut self, _byte_offset: usize, _pixels: &[u32]) {
            self.row_writes += 1;
        }

        fn write_row_bytes(&mut self, _byte_offset: usize, _bytes: &[u8]) {
            self.row_writes += 1;
        }

        fn present_rect(&mut self, rect: Rect, surface: &Surface) -> Option<bool> {
            assert_eq!(surface.width(), self.width);
            assert_eq!(surface.height(), self.height);
            self.presented.push(rect);
            Some(true)
        }

        fn shutdown(&mut self) {
            self.shut_down = true;
        }
    }

    #[test]
    fn virtio_gpu_2d_accelerated_sink_presents_dirty_rects_and_reports_gpu_accel() {
        let mut svc = CompositorService::new(800, 600, MockVirtioGpuSink::new(800, 600));
        assert_eq!(svc.blits(), 1);
        assert_eq!(svc.sink().row_writes, 0);
        assert_eq!(svc.sink().presented.len(), 1);
        assert_eq!(svc.sink().presented[0], Rect::new(0, 0, 800, 600));

        // Request::Info reports bit 0 (hardware display) | bit 1 (VirtIO-GPU 2D acceleration) = 3.
        let info = svc.dispatch(Request::Info, None);
        assert_eq!(info.status, UI_STATUS_OK);
        assert_eq!(info.w1, 800);
        assert_eq!(info.w2, 600);
        assert_eq!(info.w3, 32);
        assert_eq!(info.w4, 3);
        assert_eq!(info.w6, 1);

        // Moving pointer triggers an accelerated dirty-rect present without row-wise GOP writes.
        svc.handle_raw_evdev(rustic_ui::EV_REL, rustic_ui::REL_X, 24);
        assert!(svc.blits() >= 2);
        assert_eq!(svc.sink().row_writes, 0);
        assert!(svc.sink().presented.len() >= 2);

        svc.shutdown_sink();
        assert!(svc.sink().shut_down);
    }
}
