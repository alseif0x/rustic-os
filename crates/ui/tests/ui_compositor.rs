// SPDX-License-Identifier: Apache-2.0
//! Tier-1 verification tests for `rustic-ui`: multi-window compositor z-order & damage,
//! semantic tree focus/action dispatch, W2 Unicode bitmap font coverage, strictly bounded
//! authorized capture, and linear framebuffer pixel blitting.

use std::collections::BTreeSet;

use rustic_ui::input::{
    KEY_1, KEY_A, KEY_BACKSPACE, KEY_ENTER, KEY_ESC, KEY_LEFTSHIFT, KEY_SLASH, KEY_SPACE, KEY_TAB,
    KEY_UP, REL_X, REL_Y,
};
use rustic_ui::{
    ABS_MAX, ActionEvent, BTN_LEFT, BTN_RIGHT, Color, DOCK_PINNED_APPS, DamageTracker, Desktop,
    DesktopOutcome, EV_KEY, EV_REL, EV_SYN, GLYPH_HEIGHT, GLYPH_WIDTH, InputEvent, KeyKind,
    MAX_DAMAGE_RECTS, MAX_WINDOWS, MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH, MouseButton, PixelFormat,
    Rect, Role, SemanticNode, SemanticTree, Surface, UiError, WindowChrome, decode_evdev,
    draw_text, evdev_key_to_kind, lookup_glyph, measure_text,
};

#[test]
fn multi_window_z_order_activation_close_and_damage() {
    let mut desktop = Desktop::new(640, 480);

    // First render drains initial full-screen damage; second render with no changes is clean.
    {
        let (surf, dirty) = desktop.render();
        assert_eq!(surf.width(), 640);
        assert_eq!(surf.height(), 480);
        assert_eq!(dirty, &[Rect::new(0, 0, 640, 480)]);
    }
    {
        let (_, dirty) = desktop.render();
        assert!(dirty.is_empty());
    }

    // Degenerate window bounds are rejected cleanly.
    assert_eq!(
        desktop.open_window(1, String::from("Tiny"), Rect::new(10, 10, 8, 8)),
        Err(UiError::InvalidGeometry)
    );

    let w1 = desktop
        .open_window(10, String::from("Terminal"), Rect::new(20, 84, 200, 140))
        .expect("open w1");
    let w2 = desktop
        .open_window(11, String::from("Editor"), Rect::new(250, 84, 200, 140))
        .expect("open w2");
    let w3 = desktop
        .open_window(12, String::from("Browser"), Rect::new(120, 230, 240, 160))
        .expect("open w3");

    let list = desktop.list_windows();
    assert_eq!(list.len(), 3);
    assert_eq!(list[0].id, w1);
    assert_eq!(list[0].z_order, 0);
    assert!(!list[0].active);
    assert_eq!(list[1].id, w2);
    assert_eq!(list[1].z_order, 1);
    assert!(!list[1].active);
    assert_eq!(list[2].id, w3);
    assert_eq!(list[2].z_order, 2);
    assert!(list[2].active);
    assert_eq!(desktop.active_window_id(), Some(w3));

    {
        let (_, dirty) = desktop.render();
        assert!(!dirty.is_empty());
    }

    // Activate w1 -> promoted to top z-order; w3 becomes inactive.
    desktop.activate_window(w1).expect("activate w1");
    let list = desktop.list_windows();
    assert_eq!(list[2].id, w1);
    assert!(list[2].active);
    assert!(!list[1].active);
    assert_eq!(desktop.active_window_id(), Some(w1));

    {
        let pal = desktop.shell_palette();
        let (surf, dirty) = desktop.render();
        assert!(!dirty.is_empty());
        // Check Aurora Forge v5 title-bar fill (between title and Forge Capsules).
        let w1_title = WindowChrome::title_bar_rect(Rect::new(20, 84, 200, 140));
        let w3_title = WindowChrome::title_bar_rect(Rect::new(120, 230, 240, 160));
        let w1_min = WindowChrome::minimize_button_rect(Rect::new(20, 84, 200, 140));
        let w3_min = WindowChrome::minimize_button_rect(Rect::new(120, 230, 240, 160));
        let w1_top = surf.get_pixel(w1_min.x - 4, w1_title.y + 4).unwrap();
        let w1_bot = surf.get_pixel(w1_min.x - 4, w1_title.bottom() - 4).unwrap();
        assert!(w1_top != pal.title_inactive && w1_top.r > w1_bot.r);
        assert_eq!(
            surf.get_pixel(w3_min.x - 4, w3_title.y + 4),
            Some(pal.title_inactive)
        );
        // Active vs inactive Forge Capsules render distinct muted vs active surfaces.
        let w1_close = WindowChrome::close_button_rect(Rect::new(20, 84, 200, 140));
        let w3_close = WindowChrome::close_button_rect(Rect::new(120, 230, 240, 160));
        assert_ne!(
            surf.get_pixel(w1_close.x + 2, w1_close.y + 2),
            surf.get_pixel(w3_close.x + 2, w3_close.y + 2)
        );
    }

    // Close active top window w1 -> top remaining visible window (w3) becomes active.
    desktop.close_window(w1).expect("close w1");
    assert!(desktop.window(w1).is_none());
    assert_eq!(desktop.active_window_id(), Some(w3));
    assert_eq!(desktop.list_windows().len(), 2);

    {
        let pal = desktop.shell_palette();
        let (surf, dirty) = desktop.render();
        assert!(!dirty.is_empty());
        // Former w1 interior reverts cleanly to Aurora Forge atmospheric wallpaper (no window body).
        assert_ne!(surf.get_pixel(60, 100), Some(pal.window_bg));
    }

    // Verify MAX_WINDOWS limit enforcement.
    for i in 2..MAX_WINDOWS {
        desktop
            .open_window(
                100 + i as u64,
                format!("Win {i}"),
                Rect::new((i as i32) * 10, 40, 100, 80),
            )
            .expect("open up to MAX_WINDOWS");
    }
    assert_eq!(
        desktop.open_window(999, String::from("Overflow"), Rect::new(0, 0, 100, 80)),
        Err(UiError::TooManyWindows)
    );

    // Verify DamageTracker coalesces cleanly when exceeding MAX_DAMAGE_RECTS.
    let mut tracker = DamageTracker::new();
    for i in 0..MAX_DAMAGE_RECTS {
        tracker.mark_dirty(Rect::new((i as i32) * 12, 0, 10, 10));
    }
    assert_eq!(tracker.rects().len(), MAX_DAMAGE_RECTS);
    tracker.mark_dirty(Rect::new(300, 50, 20, 30));
    assert!(tracker.is_dirty());
    assert_eq!(tracker.rects().len(), 1);
    assert_eq!(tracker.rects()[0], Rect::new(0, 0, 320, 80));
    tracker.clear();
    assert!(!tracker.is_dirty());
}

#[test]
fn semantic_tree_focus_actions_and_visible_focus_ring() {
    // Roundtrip all semantic roles.
    let all_roles = [
        Role::Window,
        Role::Document,
        Role::Heading,
        Role::Paragraph,
        Role::Link,
        Role::List,
        Role::ListItem,
        Role::Container,
        Role::Image,
        Role::Button,
        Role::Form,
        Role::Label,
        Role::TextInput,
        Role::StatusBar,
    ];
    for role in all_roles {
        assert_eq!(Role::from_str(role.as_str()), Some(role));
    }
    assert_eq!(Role::from_str("unknown_role"), None);

    let mut desktop = Desktop::new(640, 480);
    let win_bounds = Rect::new(40, 30, 360, 240);
    let wid = desktop
        .open_window(42, String::from("Login"), win_bounds)
        .expect("open window");
    let client = desktop.window(wid).expect("win").client_rect();

    let mut tree = SemanticTree::for_window("Login", client);
    let heading_id = tree.add_node(
        0,
        SemanticNode {
            text: String::from("Sign In"),
            ..SemanticNode::new(0, Role::Heading, "Heading", Rect::new(12, 8, 200, 20))
        },
    );
    let label_id = tree.add_node(
        0,
        SemanticNode {
            text: String::from("User:"),
            ..SemanticNode::new(0, Role::Label, "UserLabel", Rect::new(12, 36, 80, 20))
        },
    );
    let input_rect = Rect::new(12, 60, 200, 28);
    let input_id = tree.add_node(
        0,
        SemanticNode {
            actions: vec![String::from("focus"), String::from("set_value")],
            ..SemanticNode::new(0, Role::TextInput, "Username", input_rect)
        },
    );
    let button_rect = Rect::new(12, 100, 120, 28);
    let button_id = tree.add_node(
        0,
        SemanticNode {
            text: String::from("Submit"),
            actions: vec![String::from("focus"), String::from("click")],
            ..SemanticNode::new(0, Role::Button, "Submit", button_rect)
        },
    );
    let link_id = tree.add_node(
        0,
        SemanticNode {
            text: String::from("Help"),
            href: String::from("https://fixture.local/help"),
            actions: vec![String::from("focus"), String::from("click")],
            ..SemanticNode::new(0, Role::Link, "HelpLink", Rect::new(12, 140, 80, 20))
        },
    );

    assert_eq!(tree.find_by_role(Role::Heading), vec![heading_id]);
    assert_eq!(tree.find_by_name("Username"), Some(input_id));
    assert_eq!(tree.focusable_ids(), vec![input_id, button_id, link_id]);
    assert!(!tree.set_focus(label_id));

    // Focus traversal cycles cleanly across focusable nodes.
    assert_eq!(tree.focus_next(), Some(input_id));
    assert_eq!(tree.focused_node(), Some(input_id));
    assert_eq!(tree.focus_next(), Some(button_id));
    assert_eq!(tree.focus_next(), Some(link_id));
    assert_eq!(tree.focus_next(), Some(input_id));

    desktop.set_window_tree(wid, tree).expect("set tree");

    // Programmatic focus alone draws no ring; keyboard navigation reveals it in the accent.
    let accent = desktop.shell_palette().accent;
    let ring_at = |desktop: &mut Desktop, rect: Rect| {
        let (surf, _) = desktop.render();
        surf.get_pixel(client.x + rect.x + (rect.w / 2) as i32, client.y + rect.y) == Some(accent)
    };
    assert!(!ring_at(&mut desktop, input_rect));
    for expected in [button_id, link_id, input_id] {
        let _ = desktop.handle_input(InputEvent::Key {
            code: KEY_TAB,
            pressed: true,
        });
        assert_eq!(
            desktop.window(wid).expect("win").tree.focused_node(),
            Some(expected)
        );
    }
    assert!(ring_at(&mut desktop, input_rect));
    assert!(!ring_at(&mut desktop, button_rect));

    // Dispatch set_value on TextInput.
    let ev_set = desktop
        .dispatch_action(wid, input_id, "set_value", "alice")
        .expect("set_value");
    assert_eq!(
        ev_set,
        ActionEvent {
            window_id: wid,
            node_id: input_id,
            action: String::from("set_value"),
            arg: String::from("alice"),
        }
    );
    let summary = desktop.window(wid).expect("win").tree.encode_summary();
    assert!(summary.contains("name=\"Username\""));
    assert!(summary.contains("value=\"alice\""));
    assert!(summary.contains("focused=true"));

    // Dispatch click on Button -> moves focus to Button and updates visual focus ring.
    let ev_click = desktop
        .dispatch_action(wid, button_id, "click", "")
        .expect("click button");
    assert_eq!(ev_click.node_id, button_id);
    assert_eq!(
        desktop.window(wid).expect("win").tree.focused_node(),
        Some(button_id)
    );
    assert!(ring_at(&mut desktop, button_rect));
    assert!(!ring_at(&mut desktop, input_rect));

    // Negative action checks.
    assert_eq!(
        desktop.dispatch_action(wid, button_id, "set_value", "nope"),
        Err(UiError::UnsupportedAction)
    );
    assert_eq!(
        desktop.dispatch_action(wid, label_id, "click", ""),
        Err(UiError::UnsupportedAction)
    );
    assert_eq!(
        desktop.dispatch_action(wid, 9999, "click", ""),
        Err(UiError::NodeNotFound)
    );
    assert_eq!(
        desktop.dispatch_action(9999, button_id, "click", ""),
        Err(UiError::WindowNotFound)
    );
}

#[test]
fn w2_unicode_rendering_spanish_greek_cjk_zero_replacement() {
    // 1. All 95 printable ASCII codepoints are distinct, non-replaced, and non-space glyphs have ink.
    let mut ascii_bitmaps = BTreeSet::new();
    for code in 0x20u8..=0x7Eu8 {
        let ch = char::from(code);
        let lookup = lookup_glyph(ch);
        assert!(!lookup.replaced, "ASCII {ch:?} must not be replaced");
        assert!(
            ascii_bitmaps.insert(lookup.rows),
            "ASCII {ch:?} (0x{code:02X}) duplicated another bitmap"
        );
        if ch != ' ' {
            assert!(
                lookup.rows.iter().any(|&row| row != 0),
                "ASCII {ch:?} must have non-zero ink"
            );
        }
    }
    assert_eq!(ascii_bitmaps.len(), 95);

    // 2. W2 trilingual scripts: Spanish/Latin-1, Greek, and CJK.
    let samples = [
        "¡Hola España! áéíóúüñ ÁÉÍÓÚÜÑ",
        "Ελληνικά Αβγδ Ωμέγα",
        "日本語 中文 漢字 世界",
    ];
    for sample in samples {
        let (mw, mh) = measure_text(sample);
        assert_eq!(mw, (sample.chars().count() as u32) * GLYPH_WIDTH);
        assert_eq!(mh, GLYPH_HEIGHT);

        let mut surf = Surface::new(mw + 8, mh + 8, Color::DESKTOP_BG);
        let stats = draw_text(&mut surf, 4, 4, Color::TEXT_PRIMARY, sample, None);
        assert_eq!(
            stats.replaced_count, 0,
            "unexpected replacement in {sample:?}"
        );
        assert_eq!(stats.codepoints, sample.chars().count() as u32);
        assert_eq!((stats.width, stats.height), (mw, mh));

        let cap = surf
            .capture_region(Rect::new(4, 4, mw, mh), Color::DESKTOP_BG)
            .expect("capture rendered text");
        assert!(cap.non_bg_pixels > 0, "blank render for {sample:?}");
        assert!(
            cap.distinct_colors >= 2,
            "expected foreground + background colors for {sample:?}"
        );

        for ch in sample.chars() {
            let g = lookup_glyph(ch);
            assert!(!g.replaced, "codepoint {ch:?} unexpectedly replaced");
            if ch != ' ' {
                assert!(
                    g.rows.iter().any(|&r| r != 0),
                    "codepoint {ch:?} rendered blank"
                );
            }
        }
    }

    // 3. Deterministic CJK / Hiragana / Katakana / punctuation synthesis produces zero replacements.
    for extra in [
        '龍', '電', 'あ', 'の', 'ア', 'ン', '。', '「', '」', '€', '—', '•',
    ] {
        let g = lookup_glyph(extra);
        assert!(!g.replaced, "extra W2 glyph {extra:?} replaced");
        assert!(g.rows.iter().any(|&r| r != 0));
    }

    // 4. Genuine replacement character and control characters report replaced = true.
    assert!(lookup_glyph('\u{FFFD}').replaced);
    assert!(lookup_glyph('\0').replaced);
    let mut err_surf = Surface::new(32, 24, Color::BLACK);
    let err_stats = draw_text(&mut err_surf, 0, 0, Color::WHITE, "A\u{FFFD}B", None);
    assert_eq!(err_stats.codepoints, 3);
    assert_eq!(err_stats.replaced_count, 1);
}

#[test]
fn bounded_authorized_capture_and_cross_window_isolation() {
    let mut desktop = Desktop::new(640, 480);

    let win_a_bounds = Rect::new(40, 40, 260, 180);
    let win_a = desktop
        .open_window(10, String::from("AuthorizedApp"), win_a_bounds)
        .expect("open win_a");
    let client_a = desktop.window(win_a).expect("win_a").client_rect();
    let mut tree_a = SemanticTree::for_window("AuthorizedApp", client_a);
    tree_a.add_node(
        0,
        SemanticNode {
            text: String::from("Public Status: OK"),
            ..SemanticNode::new(0, Role::Paragraph, "Status", Rect::new(10, 10, 200, 24))
        },
    );
    desktop.set_window_tree(win_a, tree_a).expect("set tree_a");

    // Open overlapping Window B filled with a distinct secret marker color on top of Window A.
    let secret_color = Color::rgb(0xE1, 0x1D, 0x48);
    let win_b_bounds = Rect::new(80, 60, 240, 160);
    let win_b = desktop
        .open_window(20, String::from("SecretVault"), win_b_bounds)
        .expect("open win_b");
    let client_b = desktop.window(win_b).expect("win_b").client_rect();
    let secret_surf = Surface::new(client_b.w, client_b.h, secret_color);
    desktop
        .set_window_surface(win_b, secret_surf)
        .expect("set secret surface");

    // Valid authorized sub-region inside Window A succeeds deterministically and NEVER leaks Window B!
    let authorized = Rect::new(40, 40, 220, 120);
    let requested = Rect::new(44, 44, 180, 90);
    let cap1 = desktop
        .capture_authorized_region(win_a, authorized, requested)
        .expect("valid authorized capture");
    let cap2 = desktop
        .capture_authorized_region(win_a, authorized, requested)
        .expect("repeat capture");

    assert_eq!(cap1.rect, requested);
    assert_eq!(
        cap1.rgb_bytes.len(),
        (requested.w * requested.h * 3) as usize
    );
    assert!(cap1.non_bg_pixels > 0);
    assert!(cap1.distinct_colors >= 2);
    assert_eq!(cap1.fnv1a_hash, cap2.fnv1a_hash);
    assert_eq!(cap1.rgb_bytes, cap2.rgb_bytes);

    // Ensure zero pixels from overlapping Window B leaked into Window A's capture!
    let (rgb_triples, _) = cap1.rgb_bytes.as_chunks::<3>();
    assert!(
        !rgb_triples.contains(&[secret_color.r, secret_color.g, secret_color.b]),
        "cross-window pixel leak detected"
    );

    // Strictly reject out-of-authorized-selection and out-of-window captures.
    assert_eq!(
        desktop.capture_authorized_region(win_a, authorized, Rect::new(44, 44, 230, 90)),
        Err(UiError::Unauthorized)
    );
    assert_eq!(
        desktop.capture_authorized_region(
            win_a,
            Rect::new(0, 0, 300, 300),
            Rect::new(44, 44, 40, 40)
        ),
        Err(UiError::Unauthorized)
    );
    assert_eq!(
        desktop.capture_authorized_region(win_a, win_b_bounds, Rect::new(100, 100, 40, 40)),
        Err(UiError::Unauthorized)
    );
    assert_eq!(
        desktop.capture_authorized_region(win_a, authorized, Rect::new(50, 50, 0, 20)),
        Err(UiError::OutOfBounds)
    );

    // Window extending past desktop edge: inside window/authorized but outside desktop -> OutOfBounds.
    let edge_bounds = Rect::new(580, 40, 120, 100);
    let edge_win = desktop
        .open_window(30, String::from("Edge"), edge_bounds)
        .expect("open edge window");
    assert_eq!(
        desktop.capture_authorized_region(edge_win, edge_bounds, Rect::new(620, 50, 40, 40)),
        Err(UiError::OutOfBounds)
    );

    // Hidden or missing window -> WindowNotFound.
    desktop
        .set_window_visible(win_a, false)
        .expect("hide win_a");
    assert_eq!(
        desktop.capture_authorized_region(win_a, authorized, requested),
        Err(UiError::WindowNotFound)
    );
    assert_eq!(
        desktop.capture_authorized_region(9999, authorized, requested),
        Err(UiError::WindowNotFound)
    );

    // Surface::capture_region bounds checks.
    let small = Surface::new(16, 16, Color::BLACK);
    assert!(
        small
            .capture_region(Rect::new(0, 0, 0, 4), Color::BLACK)
            .is_none()
    );
    assert!(
        small
            .capture_region(Rect::new(-1, 0, 4, 4), Color::BLACK)
            .is_none()
    );
    assert!(
        small
            .capture_region(Rect::new(12, 12, 8, 8), Color::BLACK)
            .is_none()
    );
}

#[test]
fn linear_framebuffer_bgrx32_and_rgbx32_blitting_and_alpha() {
    let mut surf = Surface::new(8, 6, Color::rgb(0x10, 0x20, 0x30));
    let c1 = Color::rgb(0x12, 0x34, 0x56);
    let c2 = Color::rgb(0xAA, 0xBB, 0xCC);
    surf.set_pixel(2, 1, c1);
    surf.set_pixel(3, 1, c2);

    // Alpha blending over opaque destination.
    let overlay = Color::rgba(0xFF, 0x00, 0x00, 0x80);
    let blended = overlay.blend_over(Color::rgb(0x00, 0x00, 0xFF));
    assert_eq!(blended.a, 255);
    assert!((126..=130).contains(&blended.r));
    assert!((125..=129).contains(&blended.b));

    // Padded pitch (10 pixels per row = 40 bytes) for BGRX32.
    let pitch = 40usize;
    let mut fb_bgrx = vec![0xEEu8; pitch * 6];
    let dirty = [Rect::new(2, 1, 2, 1), Rect::new(-4, -4, 2, 2)];
    surf.copy_to_linear_fb(&mut fb_bgrx, pitch, PixelFormat::BGRX32, &dirty);

    // Pixel (2, 1) -> [B, G, R, 0] = [0x56, 0x34, 0x12, 0x00].
    let off_2_1 = pitch + 2 * 4;
    assert_eq!(&fb_bgrx[off_2_1..off_2_1 + 4], &[0x56, 0x34, 0x12, 0x00]);
    // Pixel (3, 1) -> [B, G, R, 0] = [0xCC, 0xBB, 0xAA, 0x00].
    let off_3_1 = pitch + 3 * 4;
    assert_eq!(&fb_bgrx[off_3_1..off_3_1 + 4], &[0xCC, 0xBB, 0xAA, 0x00]);
    // Untouched pixel outside dirty rect retains sentinel byte.
    assert_eq!(&fb_bgrx[0..4], &[0xEE, 0xEE, 0xEE, 0xEE]);

    // RGBX32 layout -> [R, G, B, 0].
    let mut fb_rgbx = vec![0x00u8; pitch * 6];
    surf.copy_to_linear_fb(
        &mut fb_rgbx,
        pitch,
        PixelFormat::RGBX32,
        &[Rect::new(2, 1, 2, 1)],
    );
    assert_eq!(&fb_rgbx[off_2_1..off_2_1 + 4], &[0x12, 0x34, 0x56, 0x00]);
    assert_eq!(&fb_rgbx[off_3_1..off_3_1 + 4], &[0xAA, 0xBB, 0xCC, 0x00]);

    // Clipped surface blit preserves pixels outside clip rect.
    let patch = Surface::new(4, 4, Color::WHITE);
    surf.blit(0, 0, &patch, Some(Rect::new(1, 1, 2, 2)));
    assert_eq!(surf.get_pixel(0, 0), Some(Color::rgb(0x10, 0x20, 0x30)));
    assert_eq!(surf.get_pixel(1, 1), Some(Color::WHITE));
    assert_eq!(surf.get_pixel(2, 2), Some(Color::WHITE));
    assert_eq!(surf.get_pixel(3, 3), Some(Color::rgb(0x10, 0x20, 0x30)));
}

#[test]
fn evdev_decoding_qwerty_and_pointer_clamp() {
    assert_eq!(decode_evdev(EV_SYN, 0, 0), None);
    assert_eq!(
        decode_evdev(EV_KEY, BTN_LEFT, 1),
        Some(InputEvent::PointerButton {
            button: MouseButton::Left,
            pressed: true,
        })
    );
    assert_eq!(
        decode_evdev(EV_KEY, BTN_LEFT, 0),
        Some(InputEvent::PointerButton {
            button: MouseButton::Left,
            pressed: false,
        })
    );
    assert_eq!(decode_evdev(EV_KEY, BTN_LEFT, 2), None);
    assert_eq!(
        decode_evdev(EV_KEY, BTN_RIGHT, 1),
        Some(InputEvent::PointerButton {
            button: MouseButton::Right,
            pressed: true,
        })
    );
    assert_eq!(
        decode_evdev(EV_KEY, KEY_A, 1),
        Some(InputEvent::Key {
            code: KEY_A,
            pressed: true,
        })
    );
    assert_eq!(
        decode_evdev(EV_KEY, KEY_A, 2),
        Some(InputEvent::Key {
            code: KEY_A,
            pressed: true,
        })
    );
    assert_eq!(
        decode_evdev(EV_KEY, KEY_A, 0),
        Some(InputEvent::Key {
            code: KEY_A,
            pressed: false,
        })
    );
    assert_eq!(
        decode_evdev(EV_REL, REL_X, (-12i32) as u32),
        Some(InputEvent::PointerMoveRel { dx: -12, dy: 0 })
    );
    assert_eq!(
        decode_evdev(EV_REL, REL_Y, 9),
        Some(InputEvent::PointerMoveRel { dx: 0, dy: 9 })
    );

    assert_eq!(evdev_key_to_kind(KEY_A, false), Some(KeyKind::Char('a')));
    assert_eq!(evdev_key_to_kind(KEY_A, true), Some(KeyKind::Char('A')));
    assert_eq!(evdev_key_to_kind(KEY_1, false), Some(KeyKind::Char('1')));
    assert_eq!(evdev_key_to_kind(KEY_1, true), Some(KeyKind::Char('!')));
    assert_eq!(evdev_key_to_kind(KEY_SLASH, true), Some(KeyKind::Char('?')));
    assert_eq!(
        evdev_key_to_kind(KEY_SPACE, false),
        Some(KeyKind::Char(' '))
    );
    assert_eq!(evdev_key_to_kind(KEY_ENTER, false), Some(KeyKind::Enter));
    assert_eq!(
        evdev_key_to_kind(KEY_BACKSPACE, false),
        Some(KeyKind::Backspace)
    );
    assert_eq!(evdev_key_to_kind(KEY_TAB, false), Some(KeyKind::Tab));
    assert_eq!(evdev_key_to_kind(KEY_ESC, false), Some(KeyKind::Escape));
    assert_eq!(evdev_key_to_kind(KEY_UP, false), Some(KeyKind::Up));
    assert_eq!(evdev_key_to_kind(KEY_LEFTSHIFT, true), None);

    // Pointer move abs + rel clamping and arrow cursor rendering without polluting captures.
    let mut desktop = Desktop::new(640, 480);
    assert!(!desktop.pointer().visible);
    let _ = desktop.handle_input(InputEvent::PointerMoveAbs {
        x_norm: ABS_MAX,
        y_norm: ABS_MAX,
    });
    assert_eq!((desktop.pointer().x, desktop.pointer().y), (639, 479));
    assert!(desktop.pointer().visible);

    let _ = desktop.handle_input(InputEvent::PointerMoveRel { dx: 50, dy: 50 });
    assert_eq!((desktop.pointer().x, desktop.pointer().y), (639, 479));
    let _ = desktop.handle_input(InputEvent::PointerMoveRel {
        dx: -1000,
        dy: -1000,
    });
    assert_eq!((desktop.pointer().x, desktop.pointer().y), (0, 0));

    let _ = desktop.handle_input(InputEvent::PointerMoveRel { dx: 100, dy: 80 });
    let (surf, dirty) = desktop.render();
    assert!(!dirty.is_empty());
    // Cursor tip at (100, 80) is black outline; interior at (101, 82) is white fill.
    assert_eq!(surf.get_pixel(100, 80), Some(Color::BLACK));
    assert_eq!(surf.get_pixel(101, 82), Some(Color::WHITE));
}

#[test]
fn interactive_drag_close_taskbar_pills_and_keyboard_routing() {
    let mut desktop = Desktop::new(640, 480);

    // Window 1: Form with TextInput and Button.
    let w1_bounds = Rect::new(40, 40, 260, 180);
    let w1 = desktop
        .open_window(10, String::from("Form"), w1_bounds)
        .expect("open w1");
    let client1 = desktop.window(w1).unwrap().client_rect();
    let mut tree1 = SemanticTree::for_window("Form", client1);
    let input_id = tree1.add_node(
        0,
        SemanticNode {
            actions: vec![
                String::from("focus"),
                String::from("set_value"),
                String::from("submit"),
            ],
            ..SemanticNode::new(0, Role::TextInput, "Query", Rect::new(10, 10, 180, 28))
        },
    );
    let btn_id = tree1.add_node(
        0,
        SemanticNode {
            text: String::from("Go"),
            actions: vec![String::from("focus"), String::from("click")],
            ..SemanticNode::new(0, Role::Button, "Go", Rect::new(10, 48, 80, 28))
        },
    );
    desktop.set_window_tree(w1, tree1).expect("set tree1");

    // Window 2: Raw terminal window (no TextInput, receives raw `"key"` actions).
    let w2_bounds = Rect::new(320, 60, 260, 180);
    let w2 = desktop
        .open_window(20, String::from("Terminal"), w2_bounds)
        .expect("open w2");
    assert_eq!(desktop.active_window_id(), Some(w2));

    // Type 'a' + Shift+'a' + Enter into active raw terminal window -> raw `"key"` events.
    let ev_a = desktop.handle_input(InputEvent::Key {
        code: KEY_A,
        pressed: true,
    });
    assert_eq!(
        ev_a,
        vec![DesktopOutcome::Action(ActionEvent {
            window_id: w2,
            node_id: 0,
            action: String::from("key"),
            arg: String::from("a"),
        })]
    );
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTSHIFT,
        pressed: true,
    });
    let ev_upper = desktop.handle_input(InputEvent::Key {
        code: KEY_A,
        pressed: true,
    });
    assert_eq!(
        ev_upper,
        vec![DesktopOutcome::Action(ActionEvent {
            window_id: w2,
            node_id: 0,
            action: String::from("key"),
            arg: String::from("A"),
        })]
    );
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTSHIFT,
        pressed: false,
    });
    let ev_enter = desktop.handle_input(InputEvent::Key {
        code: KEY_ENTER,
        pressed: true,
    });
    assert_eq!(
        ev_enter,
        vec![DesktopOutcome::Action(ActionEvent {
            window_id: w2,
            node_id: 0,
            action: String::from("key"),
            arg: String::from("Enter"),
        })]
    );

    // Click taskbar pill for w1 -> activates w1.
    let pill1 = desktop.taskbar_pill_rect(w1).expect("w1 pill");
    let _ = desktop.handle_input(InputEvent::PointerMoveRel {
        dx: pill1.x + 10,
        dy: pill1.y + 6,
    });
    let act_outcomes = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    assert_eq!(act_outcomes, vec![DesktopOutcome::WindowActivated(w1)]);
    assert_eq!(desktop.active_window_id(), Some(w1));
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });

    // Click inside TextInput of w1, type 'a', Backspace, type 'a', Enter -> set_value / submit.
    let input_abs_x = client1.x + 20;
    let input_abs_y = client1.y + 20;
    let cur = desktop.pointer();
    let _ = desktop.handle_input(InputEvent::PointerMoveRel {
        dx: input_abs_x - cur.x,
        dy: input_abs_y - cur.y,
    });
    let click_in = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    assert_eq!(
        click_in,
        vec![DesktopOutcome::Action(ActionEvent {
            window_id: w1,
            node_id: input_id,
            action: String::from("click"),
            arg: String::new(),
        })]
    );
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });

    let typed = desktop.handle_input(InputEvent::Key {
        code: KEY_A,
        pressed: true,
    });
    assert_eq!(
        typed,
        vec![DesktopOutcome::Action(ActionEvent {
            window_id: w1,
            node_id: input_id,
            action: String::from("set_value"),
            arg: String::from("a"),
        })]
    );
    let bs = desktop.handle_input(InputEvent::Key {
        code: KEY_BACKSPACE,
        pressed: true,
    });
    assert_eq!(
        bs,
        vec![DesktopOutcome::Action(ActionEvent {
            window_id: w1,
            node_id: input_id,
            action: String::from("set_value"),
            arg: String::new(),
        })]
    );
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_A,
        pressed: true,
    });
    let submitted = desktop.handle_input(InputEvent::Key {
        code: KEY_ENTER,
        pressed: true,
    });
    assert_eq!(
        submitted,
        vec![DesktopOutcome::Action(ActionEvent {
            window_id: w1,
            node_id: input_id,
            action: String::from("submit"),
            arg: String::from("a"),
        })]
    );

    // Tab advances focus to Button, Enter clicks Button.
    let tabbed = desktop.handle_input(InputEvent::Key {
        code: KEY_TAB,
        pressed: true,
    });
    assert_eq!(
        tabbed,
        vec![DesktopOutcome::Action(ActionEvent {
            window_id: w1,
            node_id: btn_id,
            action: String::from("focus"),
            arg: String::new(),
        })]
    );
    let enter_btn = desktop.handle_input(InputEvent::Key {
        code: KEY_ENTER,
        pressed: true,
    });
    assert_eq!(
        enter_btn,
        vec![DesktopOutcome::Action(ActionEvent {
            window_id: w1,
            node_id: btn_id,
            action: String::from("click"),
            arg: String::new(),
        })]
    );

    // Drag w1 by its title bar by (+50, +30) -> window moves cleanly and clamps to screen.
    let title1 = WindowChrome::title_bar_rect(w1_bounds);
    let grab_x = title1.x + 20;
    let grab_y = title1.y + 10;
    let cur = desktop.pointer();
    let _ = desktop.handle_input(InputEvent::PointerMoveRel {
        dx: grab_x - cur.x,
        dy: grab_y - cur.y,
    });
    let grab = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    assert_eq!(grab, vec![DesktopOutcome::WindowActivated(w1)]);

    let dragged = desktop.handle_input(InputEvent::PointerMoveRel { dx: 50, dy: 30 });
    assert_eq!(
        dragged,
        vec![DesktopOutcome::WindowMoved {
            id: w1,
            x: 90,
            y: 70,
        }]
    );
    assert_eq!(
        desktop.window(w1).unwrap().bounds,
        Rect::new(90, 70, 260, 180)
    );
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });

    // Authorized capture remains deterministic even with cursor visible directly over the window!
    let moved_bounds = desktop.window(w1).unwrap().bounds;
    let cap_a = desktop
        .capture_authorized_region(w1, moved_bounds, Rect::new(94, 98, 120, 60))
        .expect("capture under cursor");
    let _ = desktop.handle_input(InputEvent::PointerMoveRel { dx: 200, dy: 200 });
    let cap_b = desktop
        .capture_authorized_region(w1, moved_bounds, Rect::new(94, 98, 120, 60))
        .expect("capture away from cursor");
    assert_eq!(cap_a.fnv1a_hash, cap_b.fnv1a_hash);

    // Click `[X]` close button on w1 -> closes window and emits Action("close") + WindowClosed!
    let close1 = WindowChrome::close_button_rect(moved_bounds);
    let cur = desktop.pointer();
    let _ = desktop.handle_input(InputEvent::PointerMoveRel {
        dx: (close1.x + 4) - cur.x,
        dy: (close1.y + 4) - cur.y,
    });
    let closed = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    assert_eq!(
        closed,
        vec![
            DesktopOutcome::Action(ActionEvent {
                window_id: w1,
                node_id: 0,
                action: String::from("close"),
                arg: String::new(),
            }),
            DesktopOutcome::WindowClosed(w1),
        ]
    );
    assert!(desktop.window(w1).is_none());
    assert_eq!(desktop.active_window_id(), Some(w2));
}

#[test]
fn interactive_window_resize_grip_and_taskbar_launcher_buttons() {
    let mut desktop = Desktop::new(1280, 800);
    let w1_bounds = Rect::new(100, 80, 240, 160);
    let w1 = desktop
        .open_window(10, String::from("Resizable"), w1_bounds)
        .expect("open w1");
    let w2 = desktop
        .open_window(20, String::from("Second"), Rect::new(420, 100, 220, 160))
        .expect("open w2");
    assert_eq!(desktop.active_window_id(), Some(w2));

    // Render and confirm Aurora Forge v5 active/inactive borders and Dock launcher tiles paint cleanly.
    {
        let pal = desktop.shell_palette();
        let w2_bounds = desktop.window(w2).unwrap().bounds;
        let term_btn = desktop.dock_launcher_rect_by_id("terminal").unwrap();
        let (surf, dirty) = desktop.render();
        assert!(!dirty.is_empty());
        let grip = WindowChrome::resize_handle_rect(w1_bounds);
        assert_eq!(grip, Rect::new(326, 226, 14, 14));
        // Straight side borders reflect inactive vs active Aurora Forge border colors.
        assert_eq!(
            surf.get_pixel(w1_bounds.right() - 1, w1_bounds.y + 80),
            Some(pal.border_inactive)
        );
        assert_eq!(
            surf.get_pixel(w2_bounds.right() - 1, w2_bounds.y + 80),
            Some(pal.border_active)
        );
        // Floating Dock tile renders distinct frosted/icon pixels.
        assert!(term_btn.w >= 32 && term_btn.h >= 32);
        let cap = surf
            .capture_region(term_btn, pal.canvas_bg)
            .expect("dock tile capture");
        assert!(cap.distinct_colors >= 2);
    }

    // Drag w1's bottom-right corner (SouthEast resize edge) by (+60, +40) and release.
    let handle_cx = w1_bounds.right() - 2;
    let handle_cy = w1_bounds.bottom() - 2;
    let cur = desktop.pointer();
    let _ = desktop.handle_input(InputEvent::PointerMoveRel {
        dx: handle_cx - cur.x,
        dy: handle_cy - cur.y,
    });
    let press = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    assert_eq!(press, vec![DesktopOutcome::WindowActivated(w1)]);
    assert_eq!(desktop.active_window_id(), Some(w1));

    let resized = desktop.handle_input(InputEvent::PointerMoveRel { dx: 60, dy: 40 });
    let win1 = desktop.window(w1).unwrap();
    assert_eq!(win1.bounds, Rect::new(100, 80, 300, 200));
    let expected_client = win1.client_rect();
    let expected_resize = DesktopOutcome::Action(ActionEvent {
        window_id: w1,
        node_id: 0,
        action: String::from("resize"),
        arg: format!("{}x{}", expected_client.w, expected_client.h),
    });
    assert_eq!(
        resized,
        vec![
            DesktopOutcome::WindowResized {
                id: w1,
                w: 300,
                h: 200
            },
            expected_resize.clone(),
        ]
    );
    assert_eq!(
        win1.tree.get(win1.tree.root).unwrap().bounds,
        Rect::new(0, 0, expected_client.w, expected_client.h)
    );

    let release = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });
    assert_eq!(release, vec![expected_resize]);

    // Clamping: resize below minimum clamps to MIN_WINDOW_WIDTH x MIN_WINDOW_HEIGHT,
    // and oversized height clamps cleanly to work_area().bottom()!
    let tiny = desktop.resize_window(w1, 40, 20).expect("clamp min");
    assert_eq!((tiny.w, tiny.h), (MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT));
    let huge = desktop.resize_window(w1, 4000, 4000).expect("clamp max");
    assert_eq!(huge.right(), 1280);
    assert_eq!(huge.bottom(), desktop.work_area().bottom());

    // Shrink w1 clear of the Floating Dock so Intelligent Dodge reveals the pinned Dock tiles.
    let _ = desktop.resize_window(w1, 240, 160).expect("restore size");
    assert_eq!(
        DOCK_PINNED_APPS.len(),
        if cfg!(feature = "ai-ui") { 9 } else { 8 }
    );
    for (idx, app) in DOCK_PINNED_APPS.iter().enumerate() {
        let tile = desktop.dock_launcher_rect(idx).expect("pinned dock tile");
        assert_eq!(desktop.dock_launcher_rect_by_id(app.id), Some(tile));
        let cur = desktop.pointer();
        let _ = desktop.handle_input(InputEvent::PointerMoveRel {
            dx: (tile.x + tile.w as i32 / 2) - cur.x,
            dy: (tile.y + tile.h as i32 / 2) - cur.y,
        });
        let clicked = desktop.handle_input(InputEvent::PointerButton {
            button: MouseButton::Left,
            pressed: true,
        });
        assert_eq!(
            clicked,
            vec![DesktopOutcome::LaunchRequested(String::from(app.id))]
        );
        let _ = desktop.handle_input(InputEvent::PointerButton {
            button: MouseButton::Left,
            pressed: false,
        });
    }

    // Unpinned running window tiles sit cleanly to the right of pinned tiles and activate windows.
    let pill1 = desktop.taskbar_pill_rect(w1).expect("w1 dock tile");
    let pill2 = desktop.taskbar_pill_rect(w2).expect("w2 dock tile");
    let last_idx = DOCK_PINNED_APPS.len() - 1;
    let last_pinned = desktop.dock_launcher_rect(last_idx).expect("last pinned");
    assert!(pill1.x > last_pinned.right());
    assert!(pill2.x > pill1.right());
    assert_eq!(desktop.active_window_id(), Some(w1));

    let cur = desktop.pointer();
    let _ = desktop.handle_input(InputEvent::PointerMoveRel {
        dx: (pill2.x + pill2.w as i32 / 2) - cur.x,
        dy: (pill2.y + pill2.h as i32 / 2) - cur.y,
    });
    let activated = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    assert_eq!(activated, vec![DesktopOutcome::WindowActivated(w2)]);
    assert_eq!(desktop.active_window_id(), Some(w2));
}

#[test]
fn pointer_scroll_clipboard_shortcuts_and_aa_text_rendering() {
    use rustic_ui::{
        EV_REL, REL_WHEEL, decode_evdev, draw_text_aa,
        input::{KEY_C, KEY_LEFTCTRL, KEY_V},
    };

    assert_eq!(
        decode_evdev(EV_REL, REL_WHEEL, (-2i32) as u32),
        Some(InputEvent::PointerScroll { delta: -2 })
    );

    let mut desktop = Desktop::new(800, 600);
    let w1 = desktop
        .open_window(10, String::from("Editor"), Rect::new(40, 40, 320, 200))
        .unwrap();
    let mut tree = SemanticTree::for_window("Editor", Rect::new(0, 0, 316, 172));
    let mut input = SemanticNode::new(1, Role::TextInput, "url", Rect::new(8, 8, 280, 24));
    input.value = String::from("https://rustic.test");
    input.focused = true;
    input.actions = vec![String::from("set_value")];
    tree.add_node(0, input);
    desktop.set_window_tree(w1, tree).unwrap();

    // Scroll event routes to active window.
    let scroll_out = desktop.handle_input(InputEvent::PointerScroll { delta: -3 });
    assert_eq!(scroll_out.len(), 1);
    assert!(matches!(
        &scroll_out[0],
        DesktopOutcome::Action(ev) if ev.window_id == w1 && ev.action == "scroll" && ev.arg == "-3"
    ));

    // Ctrl+C copies focused TextInput value; Ctrl+V pastes it back.
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTCTRL,
        pressed: true,
    });
    let copy_out = desktop.handle_input(InputEvent::Key {
        code: KEY_C,
        pressed: true,
    });
    assert_eq!(desktop.clipboard(), "https://rustic.test");
    assert!(matches!(
        &copy_out[0],
        DesktopOutcome::Action(ev) if ev.action == "clipboard_copy" && ev.arg == "https://rustic.test"
    ));

    let paste_out = desktop.handle_input(InputEvent::Key {
        code: KEY_V,
        pressed: true,
    });
    assert!(matches!(
        &paste_out[0],
        DesktopOutcome::Action(ev) if ev.action == "set_value" && ev.arg == "https://rustic.testhttps://rustic.test"
    ));

    // 2x anti-aliased rendering produces blended half-alpha edge pixels in addition to solid pixels.
    let mut surface = Surface::new(128, 64, Color::BLACK);
    let stats = draw_text_aa(&mut surface, 4, 4, Color::WHITE, "A/X", 2, None);
    assert_eq!(stats.width, 3 * GLYPH_WIDTH * 2);
    assert_eq!(stats.height, GLYPH_HEIGHT * 2);
    assert_eq!(stats.replaced_count, 0);
    let has_aa_gray = surface.pixels().iter().any(|&px| {
        let r = (px >> 16) & 0xFF;
        r > 10 && r < 245
    });
    assert!(has_aa_gray, "2x AA text should emit blended edge pixels");
}

#[test]
fn spanish_iso_es_keymap_alt_tab_maximize_minimize_and_ttf_vector_rasterizer() {
    use rustic_ui::input::{
        KEY_2, KEY_A, KEY_APOSTROPHE, KEY_E, KEY_EQUAL, KEY_LEFTALT, KEY_LEFTSHIFT, KEY_O,
        KEY_RIGHTALT, KEY_SEMICOLON, KEY_TAB,
    };
    use rustic_ui::{Keymap, TtfFont, build_demo_sfnt_font, draw_ttf_text};

    let mut desktop = Desktop::new(800, 600);
    let w1 = desktop
        .open_window(1, String::from("Editor"), Rect::new(40, 40, 320, 220))
        .unwrap();
    let w2 = desktop
        .open_window(2, String::from("Notes"), Rect::new(100, 80, 300, 200))
        .unwrap();

    // Alt+Tab cycles focus from w2 back to w1.
    assert_eq!(desktop.active_window_id(), Some(w2));
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTALT,
        pressed: true,
    });
    let cycled = desktop.handle_input(InputEvent::Key {
        code: KEY_TAB,
        pressed: true,
    });
    assert_eq!(cycled, vec![DesktopOutcome::WindowActivated(w1)]);
    assert_eq!(desktop.active_window_id(), Some(w1));
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTALT,
        pressed: false,
    });

    // Maximize toggle expands w1 to full work_area, second toggle restores exact bounds.
    let max_b = desktop.toggle_maximize_window(w1).unwrap();
    assert_eq!(max_b, desktop.work_area());
    let restored = desktop.toggle_maximize_window(w1).unwrap();
    assert_eq!(restored, Rect::new(40, 40, 320, 220));

    // Minimize hides w1 and activates w2; activating w1 (e.g. taskbar pill) restores visibility.
    desktop.minimize_window(w1).unwrap();
    assert!(!desktop.window(w1).unwrap().visible);
    assert_eq!(desktop.active_window_id(), Some(w2));
    desktop.activate_window(w1).unwrap();
    assert!(desktop.window(w1).unwrap().visible);
    assert_eq!(desktop.active_window_id(), Some(w1));

    // Spanish ISO-ES keymap: ñ, ¡, dead-key ´+a=á, ´+o=ó, AltGr+2=@, AltGr+e=€.
    let mut tree = SemanticTree::for_window("Editor", Rect::new(0, 0, 316, 192));
    let mut input = SemanticNode::new(1, Role::TextInput, "box", Rect::new(8, 8, 280, 24));
    input.focused = true;
    input.actions = vec![String::from("set_value")];
    tree.add_node(0, input);
    desktop.set_window_tree(w1, tree).unwrap();

    desktop.set_keymap(Keymap::Es);
    assert_eq!(desktop.keymap(), Keymap::Es);
    for &code in &[
        KEY_EQUAL,
        KEY_SEMICOLON,
        KEY_APOSTROPHE,
        KEY_A,
        KEY_APOSTROPHE,
        KEY_O,
    ] {
        let _ = desktop.handle_input(InputEvent::Key {
            code,
            pressed: true,
        });
    }
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTSHIFT,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_SEMICOLON,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTSHIFT,
        pressed: false,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_RIGHTALT,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_2,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_E,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_RIGHTALT,
        pressed: false,
    });
    assert_eq!(
        desktop.window(w1).unwrap().tree.get(1).unwrap().value,
        "¡ñáóÑ@€"
    );

    // Pure `#![no_std]` SFNT TrueType vector font parses and rasterizes at 16px and 28px with AA.
    let ttf_bytes = build_demo_sfnt_font();
    let font = TtfFont::parse(&ttf_bytes).expect("valid SFNT TrueType binary");
    assert_eq!(font.units_per_em(), 1000);
    assert!(font.glyph_id('O') > 0);
    let g16 = font.rasterize(font.glyph_id('O'), 16).unwrap();
    let g28 = font.rasterize(font.glyph_id('O'), 28).unwrap();
    assert!(g28.width > g16.width && g28.height > g16.height);
    assert!(g28.alpha.contains(&255));
    assert!(g28.alpha.iter().any(|&a| a > 0 && a < 255));

    let mut surf = Surface::new(240, 64, Color::BLACK);
    let drawn = draw_ttf_text(&mut surf, &font, 24, 6, 8, Color::WHITE, "RUST OS ñ", None);
    assert_eq!(drawn, 9);
    assert!(
        surf.pixels()
            .iter()
            .any(|&px| px != Color::BLACK.to_argb_u32())
    );
}

#[test]
fn system_tray_buttons_status_text_and_ctrl_alt_l_lock_shortcut() {
    let mut desktop = Desktop::new(1280, 800);
    desktop.set_status_text("joe | V:OK | 12:15 CET");
    assert_eq!(desktop.status_text(), "joe | V:OK | 12:15 CET");
    let _ = desktop.render();

    let expected_tray = [
        (0, "approvals"),
        (1, "settings:wifi"),
        (2, "volume"),
        (3, "settings"),
        (4, "control_center"),
        (5, "drawer"),
    ];
    for (idx, expected) in expected_tray {
        let rect = desktop.tray_icon_rect(idx).expect("tray icon rect");
        let cx = rect.x + (rect.w as i32) / 2;
        let cy = rect.y + (rect.h as i32) / 2;
        let x_norm = ((cx as u64) * u64::from(ABS_MAX) / 1279) as u16;
        let y_norm = ((cy as u64) * u64::from(ABS_MAX) / 799) as u16;
        let _ = desktop.handle_input(InputEvent::PointerMoveAbs { x_norm, y_norm });
        let out = desktop.handle_input(InputEvent::PointerButton {
            button: MouseButton::Left,
            pressed: true,
        });
        match expected {
            "volume" => assert_eq!(desktop.active_tray_popup(), Some("volume")),
            "control_center" => assert_eq!(
                desktop.active_overlay(),
                rustic_ui::ShellOverlayKind::ControlCenter
            ),
            "drawer" => assert_eq!(
                desktop.active_overlay(),
                rustic_ui::ShellOverlayKind::QuickAccessDrawer
            ),
            _ => assert!(
                out.contains(&DesktopOutcome::LaunchRequested(String::from(expected))),
                "clicking tray icon {idx} must request {expected}"
            ),
        }
        let _ = desktop.handle_input(InputEvent::PointerButton {
            button: MouseButton::Left,
            pressed: false,
        });
    }

    // Ctrl+Alt+L triggers immediate lock screen launch even with no windows focused.
    let _ = desktop.handle_input(InputEvent::Key {
        code: rustic_ui::input::KEY_LEFTCTRL,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: rustic_ui::input::KEY_LEFTALT,
        pressed: true,
    });
    let lock_out = desktop.handle_input(InputEvent::Key {
        code: rustic_ui::input::KEY_L,
        pressed: true,
    });
    assert!(lock_out.contains(&DesktopOutcome::LaunchRequested(String::from("lock"))));
}

#[test]
fn fullhd_1920x1080_desktop_taskbar_and_tray_layout() {
    let mut desktop = Desktop::new(1920, 1080);
    desktop.set_status_text("joe | US | V80 | V:OK | 16:00");
    let w1 = desktop
        .open_window(
            10,
            String::from("System Monitor"),
            Rect::new(80, 60, 580, 462),
        )
        .unwrap();
    let w2 = desktop
        .open_window(11, String::from("Files"), Rect::new(720, 60, 620, 480))
        .unwrap();
    let _ = desktop.render();
    assert_eq!(desktop.surface().width(), 1920);
    assert_eq!(desktop.surface().height(), 1080);
    assert_eq!(desktop.list_windows().len(), 2);
    assert_eq!(desktop.active_window_id(), Some(w2));

    // Clicking w1's unpinned Dock tile activates w1 on a 1920x1080 screen.
    let pill1 = desktop.taskbar_pill_rect(w1).expect("w1 dock tile");
    let cx = pill1.x + (pill1.w as i32) / 2;
    let cy = pill1.y + (pill1.h as i32) / 2;
    let x_norm = ((cx as u64) * u64::from(ABS_MAX) / 1919) as u16;
    let y_norm = ((cy as u64) * u64::from(ABS_MAX) / 1079) as u16;
    let _ = desktop.handle_input(InputEvent::PointerMoveAbs { x_norm, y_norm });
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });
    assert_eq!(desktop.active_window_id(), Some(w1));

    // All 6 monochrome tray icons sit right-aligned inside the Top Bar on 1920x1080.
    let guard_rect = desktop.tray_icon_rect(0).expect("guard tray icon");
    let pwr_rect = desktop.tray_icon_rect(5).expect("power tray icon");
    let top_bar = desktop.top_bar_rect().expect("top bar rect");
    assert!(guard_rect.x > 1650);
    assert!(pwr_rect.right() <= top_bar.right());
    assert!(pwr_rect.y >= top_bar.y && pwr_rect.bottom() <= top_bar.bottom());
}

#[test]
fn m32_window_snapping_alt_arrows_and_alt_space_launcher() {
    for (w, h) in [(1280u32, 800u32), (1920u32, 1080u32)] {
        let mut desktop = Desktop::new(w, h);
        let orig = Rect::new(120, 80, 500, 360);
        let wid = desktop
            .open_window(42, String::from("Viewer"), orig)
            .unwrap();
        let work = desktop.work_area();

        // Alt+Space triggers Quick Spotlight Launcher even when a window is focused.
        let _ = desktop.handle_input(InputEvent::Key {
            code: rustic_ui::input::KEY_LEFTALT,
            pressed: true,
        });
        let space_out = desktop.handle_input(InputEvent::Key {
            code: rustic_ui::input::KEY_SPACE,
            pressed: true,
        });
        assert!(space_out.contains(&DesktopOutcome::LaunchRequested(String::from("launcher"))));

        // Alt+Left snaps to left half of work_area and emits resize action.
        let left_out = desktop.handle_input(InputEvent::Key {
            code: rustic_ui::input::KEY_LEFT,
            pressed: true,
        });
        assert_eq!(
            desktop.window(wid).unwrap().bounds,
            Rect::new(work.x, work.y, work.w / 2, work.h)
        );
        assert!(left_out.iter().any(|o| matches!(
            o,
            DesktopOutcome::Action(ev) if ev.window_id == wid && ev.action == "resize"
        )));

        // Alt+Right snaps to right half of work_area.
        let _ = desktop.handle_input(InputEvent::Key {
            code: rustic_ui::input::KEY_RIGHT,
            pressed: true,
        });
        assert_eq!(
            desktop.window(wid).unwrap().bounds,
            Rect::new(work.x + (work.w / 2) as i32, work.y, work.w / 2, work.h)
        );

        // Alt+Up maximizes to full work_area.
        let _ = desktop.handle_input(InputEvent::Key {
            code: rustic_ui::input::KEY_UP,
            pressed: true,
        });
        assert_eq!(desktop.window(wid).unwrap().bounds, work);

        // Alt+Down restores original pre-snap bounds.
        let _ = desktop.handle_input(InputEvent::Key {
            code: rustic_ui::input::KEY_DOWN,
            pressed: true,
        });
        assert_eq!(desktop.window(wid).unwrap().bounds, orig);

        let _ = desktop.handle_input(InputEvent::Key {
            code: rustic_ui::input::KEY_LEFTALT,
            pressed: false,
        });
    }
}

#[test]
fn m35_alt_tab_hud_context_menu_and_universal_shortcuts() {
    let mut desktop = Desktop::new(1280, 800);
    let w1 = desktop
        .open_window(10, String::from("Files"), Rect::new(40, 40, 320, 220))
        .unwrap();
    let w2 = desktop
        .open_window(11, String::from("Editor"), Rect::new(400, 40, 320, 220))
        .unwrap();
    let w3 = desktop
        .open_window(12, String::from("Terminal"), Rect::new(220, 300, 320, 220))
        .unwrap();
    assert_eq!(desktop.active_window_id(), Some(w3));
    assert!(!desktop.alt_tab_active());
    assert!(!desktop.context_menu_open());

    // Build a TextInput + Button inside w2 so we can test right-click routing and Ctrl+X/Ctrl+S.
    let client_w2 = desktop.window(w2).unwrap().client_rect();
    let mut tree_w2 = SemanticTree::for_window("Editor", client_w2);
    let input_id = tree_w2.add_node(
        0,
        SemanticNode {
            value: String::from("cut-me"),
            actions: vec![String::from("focus"), String::from("set_value")],
            ..SemanticNode::new(0, Role::TextInput, "LineInput", Rect::new(12, 12, 200, 28))
        },
    );
    let btn_id = tree_w2.add_node(
        0,
        SemanticNode {
            text: String::from("Row"),
            actions: vec![String::from("focus"), String::from("click")],
            ..SemanticNode::new(0, Role::Button, "FileRow", Rect::new(12, 56, 180, 24))
        },
    );
    assert!(tree_w2.set_focus(input_id));
    desktop.set_window_tree(w2, tree_w2).unwrap();

    // 1. Alt+Tab visual HUD: cycles MRU order (w3 -> w2 -> w1), Shift reverses, Escape cancels.
    let _ = desktop.handle_input(InputEvent::Key {
        code: rustic_ui::input::KEY_LEFTALT,
        pressed: true,
    });
    let step1 = desktop.handle_input(InputEvent::Key {
        code: KEY_TAB,
        pressed: true,
    });
    assert!(desktop.alt_tab_active());
    assert_eq!(desktop.active_window_id(), Some(w2));
    assert!(step1.contains(&DesktopOutcome::WindowActivated(w2)));
    let (_, dirty_hud) = desktop.render();
    assert!(!dirty_hud.is_empty());

    let step2 = desktop.handle_input(InputEvent::Key {
        code: KEY_TAB,
        pressed: true,
    });
    assert_eq!(desktop.active_window_id(), Some(w1));
    assert!(step2.contains(&DesktopOutcome::WindowActivated(w1)));

    // Shift+Alt+Tab cycles backward to w2.
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTSHIFT,
        pressed: true,
    });
    let step_back = desktop.handle_input(InputEvent::Key {
        code: KEY_TAB,
        pressed: true,
    });
    assert_eq!(desktop.active_window_id(), Some(w2));
    assert!(step_back.contains(&DesktopOutcome::WindowActivated(w2)));
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTSHIFT,
        pressed: false,
    });

    // Escape cancels Alt+Tab and restores original active window (w3).
    let cancel = desktop.handle_input(InputEvent::Key {
        code: KEY_ESC,
        pressed: true,
    });
    assert!(!desktop.alt_tab_active());
    assert_eq!(desktop.active_window_id(), Some(w3));
    assert!(cancel.contains(&DesktopOutcome::WindowActivated(w3)));

    // Alt+Tab again and release LeftAlt -> commits w2 and dismisses HUD.
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_TAB,
        pressed: true,
    });
    assert!(desktop.alt_tab_active());
    assert_eq!(desktop.active_window_id(), Some(w2));
    let _ = desktop.handle_input(InputEvent::Key {
        code: rustic_ui::input::KEY_LEFTALT,
        pressed: false,
    });
    assert!(!desktop.alt_tab_active());
    assert_eq!(desktop.active_window_id(), Some(w2));

    // 2. Universal shortcuts on w2 with focused TextInput: Ctrl+S/F/W/R/N emit "shortcut"
    // without inserting characters into TextInput, and Ctrl+X cuts into clipboard.
    let _ = desktop.handle_input(InputEvent::Key {
        code: rustic_ui::input::KEY_LEFTCTRL,
        pressed: true,
    });
    for (code, expected) in [
        (rustic_ui::input::KEY_S, "ctrl+s"),
        (rustic_ui::input::KEY_F, "ctrl+f"),
        (rustic_ui::input::KEY_W, "ctrl+w"),
        (rustic_ui::input::KEY_R, "ctrl+r"),
        (rustic_ui::input::KEY_N, "ctrl+n"),
    ] {
        let out = desktop.handle_input(InputEvent::Key {
            code,
            pressed: true,
        });
        assert!(
            out.iter().any(|o| matches!(
                o,
                DesktopOutcome::Action(ev)
                    if ev.window_id == w2 && ev.action == "shortcut" && ev.arg == expected
            )),
            "expected shortcut {expected}, got {out:?}"
        );
    }
    assert_eq!(
        desktop
            .window(w2)
            .unwrap()
            .tree
            .get(input_id)
            .unwrap()
            .value,
        "cut-me",
        "Ctrl shortcuts must not leak characters into TextInput"
    );

    let cut_out = desktop.handle_input(InputEvent::Key {
        code: rustic_ui::input::KEY_X,
        pressed: true,
    });
    assert_eq!(desktop.clipboard(), "cut-me");
    assert!(cut_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev)
            if ev.window_id == w2 && ev.node_id == input_id && ev.action == "set_value" && ev.arg.is_empty()
    )));
    let _ = desktop.handle_input(InputEvent::Key {
        code: rustic_ui::input::KEY_LEFTCTRL,
        pressed: false,
    });

    // 3. Right-click inside w2 routes "context_menu" with node_id and client coordinates.
    let move_to = |d: &mut Desktop, px: i32, py: i32| {
        let x_norm = ((px as u64) * u64::from(ABS_MAX) / 1279) as u16;
        let y_norm = ((py as u64) * u64::from(ABS_MAX) / 799) as u16;
        let _ = d.handle_input(InputEvent::PointerMoveAbs { x_norm, y_norm });
    };
    move_to(&mut desktop, client_w2.x + 30, client_w2.y + 66);
    let win_rclick = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Right,
        pressed: true,
    });
    assert!(!desktop.context_menu_open());
    assert!(win_rclick.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev)
            if ev.window_id == w2 && ev.node_id == btn_id && ev.action == "context_menu"
    )));

    // 4. Right-click empty wallpaper opens native Desktop Context Menu; clicking "Toggle Dark / Light"
    // emits LaunchRequested("toggle_theme") and closes the menu.
    move_to(&mut desktop, 900, 420);
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Right,
        pressed: true,
    });
    assert!(desktop.context_menu_open());
    let menu_rect = desktop.context_menu_rect().expect("context menu rect");
    let _ = desktop.render();
    // Item 3 (0-indexed) is "toggle_theme": y = menu_rect.y + 6 + 3*26 + 12
    move_to(
        &mut desktop,
        menu_rect.x + 40,
        menu_rect.y + 6 + 3 * 26 + 12,
    );
    let menu_click = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    assert!(!desktop.context_menu_open());
    assert!(
        menu_click.contains(&DesktopOutcome::LaunchRequested(String::from(
            "toggle_theme"
        )))
    );
}

#[test]
fn m44_tray_volume_calendar_popups_and_screenshot_shortcuts() {
    let move_to = |desktop: &mut Desktop, px: i32, py: i32| {
        let x_norm = ((px as u64) * u64::from(rustic_ui::ABS_MAX) / 1279) as u16;
        let y_norm = ((py as u64) * u64::from(rustic_ui::ABS_MAX) / 799) as u16;
        let _ = desktop.handle_input(InputEvent::PointerMoveAbs { x_norm, y_norm });
    };
    let mut desktop = Desktop::new(1280, 800);
    desktop.set_status_text("user | US | V80 | V:LCK | 15:42");
    desktop.set_tray_telemetry(Some(80), Some((2026, 12, 24)));
    let _ = desktop.render();
    assert_eq!(desktop.active_tray_popup(), None);

    // 1. Clicking [Vol] opens the interactive Volume popup; [-10], [Mute], [+10] emit actions.
    let vol_btn = desktop.tray_button_rect("volume").expect("vol tray btn");
    move_to(&mut desktop, vol_btn.x + 8, vol_btn.y + 8);
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    assert_eq!(desktop.active_tray_popup(), Some("volume"));
    let _ = desktop.render();

    let down_btn = desktop
        .volume_popup_button_rect("vol_down")
        .expect("vol_down");
    move_to(&mut desktop, down_btn.x + 8, down_btn.y + 8);
    let out_down = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    assert!(out_down.contains(&DesktopOutcome::LaunchRequested(String::from("vol_down"))));
    assert_eq!(desktop.tray_volume_pct(), 70);
    assert_eq!(desktop.active_tray_popup(), Some("volume"));

    let mute_btn = desktop
        .volume_popup_button_rect("vol_mute")
        .expect("vol_mute");
    move_to(&mut desktop, mute_btn.x + 8, mute_btn.y + 8);
    let out_mute = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    assert!(out_mute.contains(&DesktopOutcome::LaunchRequested(String::from("vol_mute"))));
    assert_eq!(desktop.tray_volume_pct(), 0);

    // 2. Clicking the taskbar clock switches to the monthly Calendar popup; Escape dismisses.
    let clk = desktop.clock_rect().expect("clock rect");
    move_to(&mut desktop, clk.x + 12, clk.y + 8);
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    assert_eq!(desktop.active_tray_popup(), Some("calendar"));
    let cal_rect = desktop.calendar_popup_rect().expect("cal popup rect");
    let (surf, _) = desktop.render();
    let cap = surf
        .capture_region(cal_rect, Color::DESKTOP_BG)
        .expect("calendar capture");
    assert!(cap.distinct_colors >= 4);

    let _ = desktop.handle_input(InputEvent::Key {
        code: rustic_ui::input::KEY_ESC,
        pressed: true,
    });
    assert_eq!(desktop.active_tray_popup(), None);

    // 3. PrintScreen and Ctrl+Shift+S emit LaunchRequested("screenshot").
    let prtsc = desktop.handle_input(InputEvent::Key {
        code: rustic_ui::KEY_SYSRQ,
        pressed: true,
    });
    assert!(prtsc.contains(&DesktopOutcome::LaunchRequested(String::from("screenshot"))));

    let _ = desktop.handle_input(InputEvent::Key {
        code: rustic_ui::input::KEY_LEFTCTRL,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: rustic_ui::input::KEY_LEFTSHIFT,
        pressed: true,
    });
    let ctrl_shift_s = desktop.handle_input(InputEvent::Key {
        code: rustic_ui::input::KEY_S,
        pressed: true,
    });
    assert!(ctrl_shift_s.contains(&DesktopOutcome::LaunchRequested(String::from("screenshot"))));
}
