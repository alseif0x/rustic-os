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
            flags: 0,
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

#[test]
fn v5_scene_golden_bytes_invalid_discriminants_and_open_window_flags() {
    let cmds = vec![
        SceneCmd::RoundedRect {
            x: 10,
            y: 20,
            w: 120,
            h: 60,
            radius: 8,
            color: 0xFF1A_2B3C,
        },
        SceneCmd::RoundedBorder {
            x: 12,
            y: 22,
            w: 116,
            h: 56,
            radius: 6,
            thickness: 2,
            color: 0xFF4D_5E6F,
        },
        SceneCmd::Gradient {
            x: 0,
            y: 0,
            w: 200,
            h: 100,
            radius: 12,
            dir: GRADIENT_DIR_DIAGONAL,
            c0: 0xFF10_2030,
            c1: 0xFF40_5060,
        },
        SceneCmd::Shadow {
            x: 24,
            y: 32,
            w: 180,
            h: 90,
            radius: 10,
            elevation: SHADOW_ELEV_ACTIVE_WINDOW,
        },
        SceneCmd::Icon {
            x: 16,
            y: 18,
            size: 24,
            icon_id: 1,
            color: 0xFFFF_AA00,
        },
        SceneCmd::TextPx {
            x: 30,
            y: 40,
            px_size: 18,
            weight: FONT_WEIGHT_BOLD,
            family: FONT_FAMILY_MONO,
            color: 0xFFEE_EEFF,
            text: String::from("Aurora v5"),
        },
    ];
    let encoded = encode_scene(&[], &cmds).unwrap();
    let (nodes, decoded) = decode_scene(&encoded).unwrap();
    assert!(nodes.is_empty());
    assert_eq!(decoded, cmds);

    // Exact little-endian wire layout matching rbus-broker's v5_wire golden test.
    let mut expected = Vec::new();
    expected.extend_from_slice(&0u32.to_le_bytes());
    expected.extend_from_slice(&6u32.to_le_bytes());
    expected.push(CMD_ROUNDED_RECT);
    expected.extend_from_slice(&10i32.to_le_bytes());
    expected.extend_from_slice(&20i32.to_le_bytes());
    expected.extend_from_slice(&120u32.to_le_bytes());
    expected.extend_from_slice(&60u32.to_le_bytes());
    expected.extend_from_slice(&8u16.to_le_bytes());
    expected.extend_from_slice(&0xFF1A_2B3Cu32.to_le_bytes());
    expected.push(CMD_ROUNDED_BORDER);
    expected.extend_from_slice(&12i32.to_le_bytes());
    expected.extend_from_slice(&22i32.to_le_bytes());
    expected.extend_from_slice(&116u32.to_le_bytes());
    expected.extend_from_slice(&56u32.to_le_bytes());
    expected.extend_from_slice(&6u16.to_le_bytes());
    expected.push(2);
    expected.extend_from_slice(&0xFF4D_5E6Fu32.to_le_bytes());
    expected.push(CMD_GRADIENT);
    expected.extend_from_slice(&0i32.to_le_bytes());
    expected.extend_from_slice(&0i32.to_le_bytes());
    expected.extend_from_slice(&200u32.to_le_bytes());
    expected.extend_from_slice(&100u32.to_le_bytes());
    expected.extend_from_slice(&12u16.to_le_bytes());
    expected.push(GRADIENT_DIR_DIAGONAL);
    expected.extend_from_slice(&0xFF10_2030u32.to_le_bytes());
    expected.extend_from_slice(&0xFF40_5060u32.to_le_bytes());
    expected.push(CMD_SHADOW);
    expected.extend_from_slice(&24i32.to_le_bytes());
    expected.extend_from_slice(&32i32.to_le_bytes());
    expected.extend_from_slice(&180u32.to_le_bytes());
    expected.extend_from_slice(&90u32.to_le_bytes());
    expected.extend_from_slice(&10u16.to_le_bytes());
    expected.push(SHADOW_ELEV_ACTIVE_WINDOW);
    expected.push(CMD_ICON);
    expected.extend_from_slice(&16i32.to_le_bytes());
    expected.extend_from_slice(&18i32.to_le_bytes());
    expected.extend_from_slice(&24u16.to_le_bytes());
    expected.extend_from_slice(&1u16.to_le_bytes());
    expected.extend_from_slice(&0xFFFF_AA00u32.to_le_bytes());
    expected.push(CMD_TEXT_PX);
    expected.extend_from_slice(&30i32.to_le_bytes());
    expected.extend_from_slice(&40i32.to_le_bytes());
    expected.extend_from_slice(&18u16.to_le_bytes());
    expected.extend_from_slice(&[FONT_WEIGHT_BOLD, FONT_FAMILY_MONO]);
    expected.extend_from_slice(&0xFFEE_EEFFu32.to_le_bytes());
    expected.extend_from_slice(&9u16.to_le_bytes());
    expected.extend_from_slice(b"Aurora v5");
    assert_eq!(encoded, expected);

    // Reject invalid v5 enum discriminants.
    let bad_cmds = [
        SceneCmd::Gradient {
            x: 0,
            y: 0,
            w: 10,
            h: 10,
            radius: 0,
            dir: 3,
            c0: 0,
            c1: 0,
        },
        SceneCmd::Shadow {
            x: 0,
            y: 0,
            w: 10,
            h: 10,
            radius: 4,
            elevation: 4,
        },
        SceneCmd::TextPx {
            x: 0,
            y: 0,
            px_size: 13,
            weight: 3,
            family: 0,
            color: 0,
            text: String::from("a"),
        },
        SceneCmd::TextPx {
            x: 0,
            y: 0,
            px_size: 13,
            weight: 0,
            family: 2,
            color: 0,
            text: String::from("b"),
        },
    ];
    for bad in bad_cmds {
        assert_eq!(encode_scene(&[], &[bad]), Err(UI_STATUS_INVALID));
    }

    // OpenWindow flags in words[6] & 0xFF are backwards-compatible with legacy 0 frames.
    let legacy = runtime::encode([
        UI_OP_OPEN_WINDOW,
        42,
        0,
        6,
        pack_i32_pair(10, 20),
        pack_u32_pair(400, 300),
        0,
        0,
    ]);
    assert_eq!(
        Request::decode(&legacy),
        Ok(Request::OpenWindow {
            owner_pid: 42,
            title_offset: 0,
            title_len: 6,
            bounds: Rect::new(10, 20, 400, 300),
            flags: 0,
        })
    );
    let flagged = Request::OpenWindow {
        owner_pid: 42,
        title_offset: 0,
        title_len: 6,
        bounds: Rect::new(10, 20, 400, 300),
        flags: 0b0001_1101,
    };
    assert_eq!(Request::decode(&flagged.encode()), Ok(flagged));
    let bad = runtime::encode([
        UI_OP_OPEN_WINDOW,
        42,
        0,
        6,
        pack_i32_pair(10, 20),
        pack_u32_pair(400, 300),
        0x100,
        0,
    ]);
    assert_eq!(Request::decode(&bad), Err(WireError::Invalid));
}

#[test]
fn m91_shell_config_wire_round_trip_partial_mask_and_invalid_rejections() {
    let packed_all = pack_shell_config(
        4,
        3,
        1,
        2,
        1,
        2,
        SHELL_CFG_MASK_ACCENT
            | SHELL_CFG_MASK_WALLPAPER
            | SHELL_CFG_MASK_LAYOUT
            | SHELL_CFG_MASK_TOPBAR
            | SHELL_CFG_MASK_CONTROLS
            | SHELL_CFG_MASK_THEME,
    );
    assert_eq!(
        packed_all,
        4u64 | (3u64 << 8)
            | (1u64 << 16)
            | (2u64 << 24)
            | (1u64 << 32)
            | (2u64 << 40)
            | (0x3Fu64 << 48)
    );

    let set_req = Request::Ext(ExtRequest::SetShellConfig(packed_all));
    assert_eq!(Request::decode(&set_req.encode()), Ok(set_req));
    let get_req = Request::Ext(ExtRequest::GetShellConfig);
    assert_eq!(Request::decode(&get_req.encode()), Ok(get_req));

    // Reply::shell_config encodes to [UI_STATUS_OK, packed, 0, 0, 0, 0, 0, 0].
    let stored = pack_shell_config(2, 1, 1, 2, 1, 0, 0);
    let rep = Reply::shell_config(stored);
    assert_eq!(
        runtime::decode(&rep.encode()),
        Ok([UI_STATUS_OK, stored, 0, 0, 0, 0, 0, 0])
    );
    assert_eq!(Reply::decode(&rep.encode()), Ok(rep));

    // Partial update masks preserve untouched fields.
    let step1 = apply_shell_config_patch(
        0,
        pack_shell_config(
            1,
            3,
            1,
            2,
            1,
            0,
            SHELL_CFG_MASK_ACCENT | SHELL_CFG_MASK_LAYOUT,
        ),
    );
    assert_eq!(step1, pack_shell_config(1, 0, 1, 0, 0, 0, 0));
    let step2 = apply_shell_config_patch(
        step1,
        pack_shell_config(
            4,
            2,
            0,
            2,
            1,
            2,
            SHELL_CFG_MASK_WALLPAPER | SHELL_CFG_MASK_CONTROLS,
        ),
    );
    assert_eq!(step2, pack_shell_config(1, 2, 1, 0, 1, 0, 0));

    // Reject out-of-range enums, unknown mask bits, reserved top byte, and non-zero trailing words.
    for bad_packed in [
        pack_shell_config(5, 0, 0, 0, 0, 0, SHELL_CFG_MASK_ACCENT),
        pack_shell_config(0, 4, 0, 0, 0, 0, SHELL_CFG_MASK_WALLPAPER),
        pack_shell_config(0, 0, 2, 0, 0, 0, SHELL_CFG_MASK_LAYOUT),
        pack_shell_config(0, 0, 0, 3, 0, 0, SHELL_CFG_MASK_TOPBAR),
        pack_shell_config(0, 0, 0, 0, 2, 0, SHELL_CFG_MASK_CONTROLS),
        pack_shell_config(0, 0, 0, 0, 0, 3, SHELL_CFG_MASK_THEME),
        pack_shell_config(0, 0, 0, 0, 0, 0, 1 << 6),
        1u64 << 56,
    ] {
        assert!(!is_valid_shell_config_packed(bad_packed));
        let frame = runtime::encode([UI_OP_SET_SHELL_CONFIG, bad_packed, 0, 0, 0, 0, 0, 0]);
        assert_eq!(Request::decode(&frame), Err(WireError::Invalid));
    }
    let bad_get = runtime::encode([UI_OP_GET_SHELL_CONFIG, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(Request::decode(&bad_get), Err(WireError::Invalid));
    let bad_set_trailing = runtime::encode([UI_OP_SET_SHELL_CONFIG, 0, 1, 0, 0, 0, 0, 0]);
    assert_eq!(Request::decode(&bad_set_trailing), Err(WireError::Invalid));
}
