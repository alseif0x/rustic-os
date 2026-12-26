// SPDX-License-Identifier: Apache-2.0
//! Unit tests for `compositor` IPC wire codecs.

use super::*;
use alloc::vec;

#[test]
fn request_reply_and_scene_codecs_round_trip() {
    let cases = [
        Request::AttachVmo {
            handle: 0x0200_0001,
            bytes: 131_072,
        },
        Request::Info,
        Request::OpenWindow {
            owner_pid: 7,
            title_offset: 0,
            title_len: 5,
            bounds: Rect::new(20, 30, 320, 240),
        },
        Request::ActivateWindow { window_id: 2 },
        Request::CloseWindow {
            window_id: 2,
            caller_pid: 7,
            is_admin: false,
        },
        Request::ListWindows {
            out_offset: 65_536,
            out_cap: 65_536,
        },
        Request::SetScene {
            window_id: 1,
            caller_pid: 7,
            is_admin: true,
            in_offset: 0,
            in_len: 512,
        },
        Request::GetTree {
            window_id: 1,
            out_offset: 65_536,
            out_cap: 65_536,
        },
        Request::DispatchAction {
            window_id: 1,
            node_id: 0,
            in_offset: 0,
            in_len: 12,
        },
        Request::PollEvent {
            window_id: 1,
            caller_pid: 7,
            is_admin: false,
            out_offset: 65_536,
            out_cap: 65_536,
        },
        Request::Capture {
            window_id: 1,
            auth_rect: Rect::new(20, 20, 300, 200),
            req_rect: Rect::new(24, 48, 120, 80),
        },
        Request::Cursor,
        Request::ResizeWindow {
            window_id: 2,
            w: 480,
            h: 320,
        },
        Request::PollLaunch {
            out_offset: 65_536,
            out_cap: 65_536,
        },
        Request::PresentSurface {
            window_id: 1,
            caller_pid: 7,
            is_admin: false,
            in_offset: 0,
            in_len: 12_288,
            width: 64,
            height: 48,
            stride_pixels: 64,
            scale: 3,
        },
        Request::SetKeymap { mode: 2 },
        Request::SetDisplayMode {
            width: 1920,
            height: 1080,
        },
        Request::Exit,
    ];
    for req in cases {
        assert_eq!(Request::decode(&req.encode()), Ok(req));
    }

    let replies = [
        Reply::ok(),
        Reply::error(UI_STATUS_UNAUTHORIZED),
        Reply::attached(131_072),
        Reply::info(1024, 768, 32, true, 2, 5),
        Reply::window_opened(3),
        Reply::list_ok(128, 2),
        Reply::scene_ok(0, 7),
        Reply::action_ok(1),
        Reply::poll_event(4, 16),
        Reply::capture_ok(0x1234_5678_9abc_def0, 420, 5, 100, 50),
        Reply::cursor(120, 80, true, true, 2, 15),
        Reply::resized(480, 320),
        Reply::poll_launch_empty(),
        Reply::poll_launch(5),
        Reply::display_mode_ok(1920, 1080, 12),
    ];
    for rep in replies {
        assert_eq!(Reply::decode(&rep.encode()), Ok(rep));
    }

    let mut btn = SemanticNode::new(2, Role::Button, "Send", Rect::new(10, 40, 80, 24));
    btn.text = String::from("Enviar ¡España!");
    btn.actions = vec![String::from("click")];
    let mut root = SemanticNode::new(0, Role::Window, "Win", Rect::new(0, 0, 300, 200));
    root.children = vec![2];
    let cmds = vec![
        SceneCmd::FillRect {
            x: 0,
            y: 0,
            w: 300,
            h: 200,
            color: 0xFFFF_FFFF,
        },
        SceneCmd::Border {
            x: 10,
            y: 40,
            w: 80,
            h: 24,
            color: 0xFF33_6699,
        },
        SceneCmd::Text {
            x: 14,
            y: 44,
            color: 0xFF00_0000,
            text: String::from("España Ελληνικά 日本語"),
        },
        SceneCmd::TextScaled {
            x: 14,
            y: 80,
            color: 0xFF1D_4ED8,
            scale: 2,
            text: String::from("RusticOS Web v6"),
        },
        SceneCmd::Image {
            x: 100,
            y: 10,
            w: 2,
            h: 2,
            argb: vec![0xFFFF_0000, 0xFF00_FF00, 0xFF00_00FF, 0xFFFF_FFFF],
        },
    ];
    let encoded = encode_scene(&[root.clone(), btn.clone()], &cmds).unwrap();
    let (dec_nodes, dec_cmds) = decode_scene(&encoded).unwrap();
    assert_eq!(dec_nodes, vec![root, btn]);
    assert_eq!(dec_cmds, cmds);

    let act = encode_action_payload("set_value", "hola España").unwrap();
    assert_eq!(
        decode_action_payload(&act),
        Ok((String::from("set_value"), String::from("hola España")))
    );

    // Reject trailing bytes and invalid frame words.
    let mut extra = encoded;
    extra.push(0);
    assert_eq!(decode_scene(&extra), Err(UI_STATUS_INVALID));
    assert_eq!(Request::decode(&[0u8; 63]), Err(WireError::Size));
    assert_eq!(Request::decode(&[0u8; 64]), Err(WireError::Invalid));
}
