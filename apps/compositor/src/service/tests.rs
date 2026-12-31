// SPDX-License-Identifier: Apache-2.0
//! Unit tests for `CompositorService`.

use super::*;
use crate::wire::{
    SceneCmd, UI_STATUS_OK, decode_action_payload, encode_action_payload, encode_scene,
};
use alloc::{format, vec};
use rustic_ui::WindowChrome;
use rustic_ui::{Role, SemanticNode};

pub(super) struct MockGopSink {
    width: u32,
    height: u32,
    pitch: u32,
    buf: Vec<u8>,
    row_writes: usize,
}

impl MockGopSink {
    pub(super) fn new(width: u32, height: u32) -> Self {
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
        (info.w1, info.w2, info.w3, info.w4 & 0b11, info.w5, info.w6),
        (640, 480, 32, 1, 0, 1)
    );
    assert_ne!(info.w4 & (1 << 2), 0, "expected ttf_enabled flag set");
    assert!(
        ((info.w4 >> 8) & 0xFFF) > 0,
        "expected non-zero glyph atlas entries"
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
            flags: 0,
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
            admin_synthetic: false,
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
            admin_synthetic: false,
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
            flags: 0,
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
            flags: 0,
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

    // Clicking pinned "files" while "Files" is already open toggle-minimizes it (no duplicate
    // launch); clicking unopened "store" then "browser" queues both launches in FIFO order.
    let files_r = svc
        .desktop()
        .dock_launcher_rect_by_id("files")
        .expect("files dock icon");
    let store_r = svc
        .desktop()
        .dock_launcher_rect_by_id("store")
        .expect("store dock icon");
    let browser_r = svc
        .desktop()
        .dock_launcher_rect_by_id("browser")
        .expect("browser dock icon");
    for rect in [files_r, store_r, browser_r] {
        let px = (rect.x + rect.w as i32 / 2) as u64;
        let py = (rect.y + rect.h as i32 / 2) as u64;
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
    assert!(
        !svc.desktop().window(win_id).unwrap().visible,
        "clicking active Files dock tile must toggle-minimize rather than spawn a duplicate"
    );

    // Undersized out_cap returns BOUNDS without dropping the queued launch!
    let too_small = svc.dispatch(
        Request::PollLaunch {
            out_offset: 65_536,
            out_cap: 2,
        },
        Some(&mut vmo),
    );
    assert_eq!(too_small.status, UI_STATUS_BOUNDS);

    // FIFO drain yields "store", then "browser", then empty.
    let first = svc.dispatch(
        Request::PollLaunch {
            out_offset: 65_536,
            out_cap: 65_536,
        },
        Some(&mut vmo),
    );
    assert_eq!((first.status, first.w1, first.w2), (UI_STATUS_OK, 5, 1));
    assert_eq!(&vmo[65_536..65_536 + first.w1 as usize], b"store");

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
            flags: 0,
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
            flags: 0,
        },
        Some(&mut vmo),
    );
    assert_eq!(open.status, UI_STATUS_OK);
    let win_id = open.w1 as u32;

    let make_scene = |val: &str| {
        let mut root = SemanticNode::new(0, Role::Window, "InputRace", Rect::new(0, 0, 356, 172));
        root.children = vec![10];
        let mut input = SemanticNode::new(10, Role::TextInput, "Field", Rect::new(10, 10, 200, 28));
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
        let mut root = SemanticNode::new(0, Role::Window, "InputRace", Rect::new(0, 0, 356, 172));
        root.children = vec![10, 11];
        let mut f10 = SemanticNode::new(10, Role::TextInput, "User", Rect::new(10, 10, 200, 28));
        f10.focused = focused_id == 10;
        f10.value = String::from(v10);
        f10.actions = vec![String::from("focus"), String::from("set_value")];
        let mut f11 = SemanticNode::new(11, Role::TextInput, "Pass", Rect::new(10, 50, 200, 28));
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
            admin_synthetic: false,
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

    fn is_virgl(&self) -> bool {
        true
    }

    fn set_display_mode(&mut self, width: u32, height: u32) -> Result<(u32, u32), u64> {
        self.width = width;
        self.height = height;
        Ok((width, height))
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
    assert_eq!(info.w4 & 0b11, 3);
    assert_ne!(info.w4 & (1 << 2), 0, "expected ttf_enabled flag set");
    assert!(
        ((info.w4 >> 40) & 0xFF_FFFF) > 0,
        "expected non-zero glyph atlas hits"
    );
    assert_eq!(info.w6, 1);

    // Moving pointer triggers an accelerated dirty-rect present without row-wise GOP writes.
    svc.handle_raw_evdev(rustic_ui::EV_REL, rustic_ui::REL_X, 24);
    assert!(svc.blits() >= 2);
    assert_eq!(svc.sink().row_writes, 0);
    assert!(svc.sink().presented.len() >= 2);

    // Dynamic VirtIO-GPU modeset to 1920x1080 resizes desktop surface and presents full frame.
    let mode_rep = svc.dispatch(
        Request::SetDisplayMode {
            width: 1920,
            height: 1080,
        },
        None,
    );
    assert_eq!(mode_rep.status, UI_STATUS_OK);
    assert_eq!((mode_rep.w1, mode_rep.w2), (1920, 1080));
    assert_eq!(
        (svc.desktop().width(), svc.desktop().height()),
        (1920, 1080)
    );
    assert_eq!(
        *svc.sink().presented.last().unwrap(),
        Rect::new(0, 0, 1920, 1080)
    );
    let info2 = svc.dispatch(Request::Info, None);
    assert_eq!((info2.w1, info2.w2), (1920, 1080));
    assert_ne!(info2.w4 & (1 << 3), 0, "expected virgl capability bit set");

    svc.shutdown_sink();
    assert!(svc.sink().shut_down);
}

#[test]
fn compositor_service_dispatches_open_flags_and_v5_scene_end_to_end() {
    use crate::wire::{
        FONT_FAMILY_SANS, FONT_WEIGHT_MEDIUM, GRADIENT_DIR_VERTICAL, SHADOW_ELEV_WINDOW,
    };
    use rustic_ui::IconId;

    let mut svc = CompositorService::new(640, 480, HeadlessSink);
    let mut vmo = vec![0u8; 65_536];
    vmo[..6].copy_from_slice(b"Aurora");
    let open = svc.dispatch(
        Request::OpenWindow {
            owner_pid: 17,
            title_offset: 0,
            title_len: 6,
            bounds: Rect::new(40, 40, 320, 220),
            flags: 0b0000_1001,
        },
        Some(&mut vmo),
    );
    assert_eq!(open.status, UI_STATUS_OK);
    let wid = open.w1 as u32;
    assert_eq!(svc.window_flags(wid), 0b0000_1001);

    let root = SemanticNode::new(0, Role::Window, "Aurora", Rect::new(0, 0, 316, 192));
    let cmds = vec![
        SceneCmd::Gradient {
            x: 0,
            y: 0,
            w: 316,
            h: 192,
            radius: 0,
            dir: GRADIENT_DIR_VERTICAL,
            c0: 0xFF0E_141E,
            c1: 0xFF1E_2838,
        },
        SceneCmd::Shadow {
            x: 20,
            y: 20,
            w: 200,
            h: 100,
            radius: 10,
            elevation: SHADOW_ELEV_WINDOW,
        },
        SceneCmd::RoundedRect {
            x: 20,
            y: 20,
            w: 200,
            h: 100,
            radius: 10,
            color: 0xFF26_3246,
        },
        SceneCmd::RoundedBorder {
            x: 20,
            y: 20,
            w: 200,
            h: 100,
            radius: 10,
            thickness: 1,
            color: 0xFF5A_82C8,
        },
        SceneCmd::Icon {
            x: 32,
            y: 34,
            size: 20,
            icon_id: IconId::ShieldCheck as u16,
            color: 0xFF38_BDF8,
        },
        SceneCmd::Icon {
            x: 4,
            y: 4,
            size: 16,
            icon_id: 9999,
            color: 0xFF00_0000,
        },
        SceneCmd::TextPx {
            x: 60,
            y: 36,
            px_size: 16,
            weight: FONT_WEIGHT_MEDIUM,
            family: FONT_FAMILY_SANS,
            color: 0xFFF8_FAFC,
            text: String::from("Aurora v5"),
        },
    ];
    let payload = encode_scene(&[root], &cmds).unwrap();
    vmo[..payload.len()].copy_from_slice(&payload);
    let rep = svc.dispatch(
        Request::SetScene {
            window_id: wid,
            caller_pid: 17,
            is_admin: false,
            in_offset: 0,
            in_len: payload.len() as u64,
        },
        Some(&mut vmo),
    );
    assert_eq!((rep.status, rep.w1), (UI_STATUS_OK, 0));
    let surf = svc
        .desktop()
        .window(wid)
        .unwrap()
        .client_surface
        .as_ref()
        .unwrap();
    assert_eq!(surf.get_pixel(100, 70), Some(Color::rgb(0x26, 0x32, 0x46)));
}

#[test]
fn compositor_service_shell_config_partial_updates_theme_and_invalid_rejections() {
    use crate::wire::{
        ExtRequest, SHELL_CFG_MASK_ACCENT, SHELL_CFG_MASK_CONTROLS, SHELL_CFG_MASK_LAYOUT,
        SHELL_CFG_MASK_THEME, SHELL_CFG_MASK_TOPBAR, SHELL_CFG_MASK_WALLPAPER, pack_shell_config,
    };
    use rustic_ui::ThemeMode;

    let mut svc = CompositorService::new(640, 480, MockGopSink::new(640, 480));
    let factory = rustic_ui::ShellConfig::default().pack_u64();
    assert_eq!(svc.shell_config_packed(), factory);
    assert_eq!(svc.desktop().theme(), ThemeMode::Dark);

    let initial = svc.dispatch(Request::Ext(ExtRequest::GetShellConfig), None);
    assert_eq!((initial.status, initial.w1), (UI_STATUS_OK, factory));

    // Partial update 1: set accent=emerald (2) + layout=taskbar (1); theme bit unset so theme stays Dark.
    let blits_before = svc.blits();
    let patch1 = pack_shell_config(
        2,
        3,
        1,
        2,
        1,
        2,
        SHELL_CFG_MASK_ACCENT | SHELL_CFG_MASK_LAYOUT,
    );
    let rep1 = svc.dispatch(Request::Ext(ExtRequest::SetShellConfig(patch1)), None);
    let expected1 = pack_shell_config(2, 1, 1, 0, 0, 0, 0);
    assert_eq!((rep1.status, rep1.w1), (UI_STATUS_OK, expected1));
    assert_eq!(svc.shell_config_packed(), expected1);
    assert_eq!(svc.desktop().theme(), ThemeMode::Dark);
    assert!(svc.blits() > blits_before);

    // Partial update 2: set wallpaper=alabaster (2), topbar=floating (2), controls=left (1), theme=light (2).
    let blits_mid = svc.blits();
    let patch2 = pack_shell_config(
        4,
        2,
        0,
        2,
        1,
        2,
        SHELL_CFG_MASK_WALLPAPER
            | SHELL_CFG_MASK_TOPBAR
            | SHELL_CFG_MASK_CONTROLS
            | SHELL_CFG_MASK_THEME,
    );
    let rep2 = svc.dispatch(Request::Ext(ExtRequest::SetShellConfig(patch2)), None);
    let expected2 = pack_shell_config(2, 2, 1, 2, 1, 1, 0);
    assert_eq!((rep2.status, rep2.w1), (UI_STATUS_OK, expected2));
    assert_eq!(svc.shell_config_packed(), expected2);
    assert_eq!(svc.desktop().theme(), ThemeMode::Light);
    assert!(svc.blits() > blits_mid);

    // Query reflects persisted packed state.
    let get2 = svc.dispatch(Request::Ext(ExtRequest::GetShellConfig), None);
    assert_eq!((get2.status, get2.w1), (UI_STATUS_OK, expected2));

    // Invalid enum / mask / reserved bits are rejected without mutating state.
    for bad in [
        pack_shell_config(5, 0, 0, 0, 0, 0, SHELL_CFG_MASK_ACCENT),
        pack_shell_config(0, 4, 0, 0, 0, 0, SHELL_CFG_MASK_WALLPAPER),
        pack_shell_config(0, 0, 2, 0, 0, 0, SHELL_CFG_MASK_LAYOUT),
        pack_shell_config(0, 0, 0, 3, 0, 0, SHELL_CFG_MASK_TOPBAR),
        pack_shell_config(0, 0, 0, 0, 2, 0, SHELL_CFG_MASK_CONTROLS),
        pack_shell_config(0, 0, 0, 0, 0, 3, SHELL_CFG_MASK_THEME),
        pack_shell_config(0, 0, 0, 0, 0, 0, 0x80),
        1u64 << 56,
    ] {
        let err = svc.dispatch(Request::Ext(ExtRequest::SetShellConfig(bad)), None);
        assert_eq!(err.status, UI_STATUS_INVALID);
    }
    assert_eq!(svc.shell_config_packed(), expected2);
    assert_eq!(svc.desktop().theme(), ThemeMode::Light);
}

#[test]
fn compositor_service_m92_telemetry_shell_control_and_animations() {
    use crate::wire::{
        ExtRequest, SHELL_CTRL_QUERY, SHELL_CTRL_SET_DND, SHELL_CTRL_SET_OVERLAY,
        SHELL_CTRL_SET_PERF_HUD, SHELL_CTRL_SET_REDUCED_MOTION, SHELL_CTRL_SET_TILING,
        pack_shell_state,
    };
    use rustic_ui::{PowerProfile, QuickDrawerTab, ShellOverlayKind, ShellTelemetry};

    let mut svc = CompositorService::new(640, 480, MockGopSink::new(640, 480));
    assert!(!svc.has_active_animations());

    let q0 = svc.dispatch(
        Request::Ext(ExtRequest::ShellControl(SHELL_CTRL_QUERY, 0, 0)),
        None,
    );
    assert_eq!((q0.status, q0.w1), (UI_STATUS_OK, 0));

    // Telemetry update without HUD/overlay stores telemetry without unnecessary blit.
    let blits0 = svc.blits();
    let t1 = ShellTelemetry {
        cpu_pct: 33,
        ram_pct: 52,
        pending_approvals: 2,
        fps: 60,
        power_profile: PowerProfile::Performance,
        ssh_active: true,
        cow_healthy: true,
        net_online: true,
        bt_enabled: false,
        wifi_connected: false,
        wifi_rssi: 0,
    };
    let rep_t1 = svc.dispatch(Request::Ext(ExtRequest::SetTelemetry(t1.pack_u64())), None);
    assert_eq!((rep_t1.status, rep_t1.w1), (UI_STATUS_OK, t1.pack_u64()));
    assert_eq!(svc.desktop().shell_telemetry(), t1);
    assert_eq!(svc.blits(), blits0);

    // Enabling Perf HUD + sending updated telemetry triggers dirty blit.
    let rep_hud = svc.dispatch(
        Request::Ext(ExtRequest::ShellControl(SHELL_CTRL_SET_PERF_HUD, 1, 0)),
        None,
    );
    assert_eq!(rep_hud.status, UI_STATUS_OK);
    let blits_hud = svc.blits();
    assert!(blits_hud > blits0);
    let t2 = ShellTelemetry { cpu_pct: 78, ..t1 };
    let rep_t2 = svc.dispatch(Request::Ext(ExtRequest::SetTelemetry(t2.pack_u64())), None);
    assert_eq!(rep_t2.status, UI_STATUS_OK);
    assert!(svc.blits() > blits_hud);

    // Open Quick Access Drawer on AiCow tab -> starts slide-in animation.
    let rep_ov = svc.dispatch(
        Request::Ext(ExtRequest::ShellControl(SHELL_CTRL_SET_OVERLAY, 2, 2)),
        None,
    );
    assert_eq!(
        (rep_ov.status, rep_ov.w1),
        (
            UI_STATUS_OK,
            pack_shell_state(
                ShellOverlayKind::QuickAccessDrawer,
                QuickDrawerTab::AiCow,
                false,
                true,
                false,
                false,
            )
        )
    );
    assert!(svc.has_active_animations());
    let mut frames = 0u32;
    while svc.has_active_animations() && frames < 30 {
        if svc.tick_animations(20) {
            svc.render_and_blit();
        }
        frames += 1;
    }
    assert!(!svc.has_active_animations());
    assert!((2..=15).contains(&frames));

    // Change overlay without changing tab (arg2=0 preserves AiCow), toggle tiling + DND + reduced motion.
    let rep_cc = svc.dispatch(
        Request::Ext(ExtRequest::ShellControl(SHELL_CTRL_SET_OVERLAY, 1, 0)),
        None,
    );
    assert_eq!(rep_cc.status, UI_STATUS_OK);
    assert_eq!(svc.desktop().drawer_tab(), QuickDrawerTab::AiCow);
    let rep_tile_on = svc.dispatch(
        Request::Ext(ExtRequest::ShellControl(SHELL_CTRL_SET_TILING, 1, 0)),
        None,
    );
    assert_eq!(rep_tile_on.status, UI_STATUS_OK);
    assert!(svc.desktop().workspace_tiling_enabled());
    let rep_tile_tog = svc.dispatch(
        Request::Ext(ExtRequest::ShellControl(SHELL_CTRL_SET_TILING, 2, 0)),
        None,
    );
    assert_eq!(rep_tile_tog.status, UI_STATUS_OK);
    assert!(!svc.desktop().workspace_tiling_enabled());
    let rep_dnd = svc.dispatch(
        Request::Ext(ExtRequest::ShellControl(SHELL_CTRL_SET_DND, 1, 0)),
        None,
    );
    assert_eq!(rep_dnd.status, UI_STATUS_OK);
    let rep_rm = svc.dispatch(
        Request::Ext(ExtRequest::ShellControl(
            SHELL_CTRL_SET_REDUCED_MOTION,
            1,
            0,
        )),
        None,
    );
    assert_eq!(
        (rep_rm.status, rep_rm.w1),
        (
            UI_STATUS_OK,
            pack_shell_state(
                ShellOverlayKind::ControlCenter,
                QuickDrawerTab::AiCow,
                false,
                true,
                true,
                true,
            )
        )
    );
    // With reduced_motion enabled, opening drawer completes immediately without active tween.
    let rep_drawer_rm = svc.dispatch(
        Request::Ext(ExtRequest::ShellControl(SHELL_CTRL_SET_OVERLAY, 2, 0)),
        None,
    );
    assert_eq!(rep_drawer_rm.status, UI_STATUS_OK);
    assert!(!svc.has_active_animations());

    // Invalid telemetry & shell_control requests fail without corrupting state.
    assert_eq!(
        svc.dispatch(Request::Ext(ExtRequest::SetTelemetry(42)), None)
            .status,
        UI_STATUS_INVALID
    );
    assert_eq!(
        svc.dispatch(
            Request::Ext(ExtRequest::SetTelemetry((1u64 << 63) | 101)),
            None
        )
        .status,
        UI_STATUS_INVALID
    );
    assert_eq!(
        svc.dispatch(Request::Ext(ExtRequest::ShellControl(9, 0, 0)), None)
            .status,
        UI_STATUS_INVALID
    );
    assert_eq!(svc.desktop().shell_telemetry(), t2);

    // OLED display luminance scaling (SHELL_CTRL_SET_BRIGHTNESS, 15..=100%).
    use crate::wire::SHELL_CTRL_SET_BRIGHTNESS;
    assert_eq!(svc.brightness_pct(), 100);
    let rep_dim = svc.dispatch(
        Request::Ext(ExtRequest::ShellControl(SHELL_CTRL_SET_BRIGHTNESS, 55, 0)),
        None,
    );
    assert_eq!(rep_dim.status, UI_STATUS_OK);
    assert_eq!(svc.brightness_pct(), 55);
    assert_eq!(
        svc.dispatch(
            Request::Ext(ExtRequest::ShellControl(SHELL_CTRL_SET_BRIGHTNESS, 10, 0)),
            None,
        )
        .status,
        UI_STATUS_INVALID
    );
    assert_eq!(svc.brightness_pct(), 55);
}
