// SPDX-License-Identifier: Apache-2.0
//! RusticOS v5.3 Block 2A integration tests: compositor-owned focus, hover/pressed visual
//! states, dynamic semantic cursors (Hand/Text/Resize), mouse-up-in-bounds click + drag-off
//! cancel + client double-click, FileDrop non-double-fire, real `Role::TextInput` caret editing,
//! empty-space blur, `disabled` node skipping, HiDPI `window_client_rect`, and outer resize apron.

use rustic_ui::input::{
    KEY_A, KEY_B, KEY_BACKSPACE, KEY_C, KEY_D, KEY_DELETE, KEY_E, KEY_END, KEY_F, KEY_HOME,
    KEY_LEFT, KEY_LEFTCTRL, KEY_RIGHT, KEY_TAB, KEY_V,
};
use rustic_ui::{
    ABS_MAX, Color, CursorShape, Desktop, DesktopOutcome, InputEvent, MouseButton, Rect,
    ResizeEdge, Role, SemanticNode, SemanticTree, Surface, ThemeMode, WindowChrome,
    WindowControlsSide,
};

fn move_abs(desktop: &mut Desktop, px: i32, py: i32) -> Vec<DesktopOutcome> {
    let max_x = desktop.width().saturating_sub(1).max(1) as u64;
    let max_y = desktop.height().saturating_sub(1).max(1) as u64;
    let x_norm = ((px.clamp(0, max_x as i32) as u64) * u64::from(ABS_MAX)).div_ceil(max_x) as u16;
    let y_norm = ((py.clamp(0, max_y as i32) as u64) * u64::from(ABS_MAX)).div_ceil(max_y) as u16;
    desktop.handle_input(InputEvent::PointerMoveAbs { x_norm, y_norm })
}

fn press_left(desktop: &mut Desktop) -> Vec<DesktopOutcome> {
    desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    })
}

fn release_left(desktop: &mut Desktop) -> Vec<DesktopOutcome> {
    desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    })
}

fn click_at(desktop: &mut Desktop, px: i32, py: i32) -> Vec<DesktopOutcome> {
    let mut out = move_abs(desktop, px, py);
    out.extend(press_left(desktop));
    out.extend(release_left(desktop));
    out
}

fn tap_key(desktop: &mut Desktop, code: u16) -> Vec<DesktopOutcome> {
    let mut out = desktop.handle_input(InputEvent::Key {
        code,
        pressed: true,
    });
    out.extend(desktop.handle_input(InputEvent::Key {
        code,
        pressed: false,
    }));
    out
}

fn rect_center(r: Rect) -> (i32, i32) {
    (r.x + (r.w / 2) as i32, r.y + (r.h / 2) as i32)
}

#[test]
fn semantic_cursors_cover_shell_chrome_buttons_inputs_documents_disabled_and_outer_resize() {
    let mut desktop = Desktop::new(1280, 800);
    let win_bounds = Rect::new(140, 100, 520, 360);
    let wid = desktop
        .open_window(10, String::from("Form"), win_bounds)
        .unwrap();
    let client = desktop.window_client_rect(desktop.window(wid).unwrap());

    let mut tree = SemanticTree::for_window("Form", client);
    let mut btn = SemanticNode::new(1, Role::Button, "Save", Rect::new(20, 20, 100, 32));
    btn.actions = vec![String::from("focus"), String::from("click")];
    tree.add_node(0, btn);

    let mut link = SemanticNode::new(2, Role::Link, "Docs", Rect::new(140, 20, 80, 28));
    link.actions = vec![String::from("focus"), String::from("click")];
    tree.add_node(0, link);

    let mut inp = SemanticNode::new(3, Role::TextInput, "Search", Rect::new(20, 70, 200, 30));
    inp.actions = vec![
        String::from("focus"),
        String::from("click"),
        String::from("set_value"),
    ];
    tree.add_node(0, inp);

    let mut row = SemanticNode::new(4, Role::ListItem, "FileRow", Rect::new(20, 114, 180, 26));
    row.actions = vec![String::from("click")];
    tree.add_node(0, row);

    let mut doc = SemanticNode::new(5, Role::Document, "Editor", Rect::new(20, 154, 240, 100));
    doc.actions = vec![String::from("drag"), String::from("key")];
    tree.add_node(0, doc);

    let mut dis_flag = SemanticNode::new(6, Role::Button, "Locked", Rect::new(280, 20, 100, 32));
    dis_flag.disabled = true;
    dis_flag.actions = vec![String::from("click")];
    tree.add_node(0, dis_flag);

    let mut dis_act = SemanticNode::new(7, Role::Button, "Muted", Rect::new(280, 70, 100, 32));
    dis_act.actions = vec![String::from("click"), String::from("disabled")];
    tree.add_node(0, dis_act);

    // Scrollbar control placed 5px from right edge of client (must NOT be stolen by resize!).
    let sb_rect = Rect::new((client.w as i32) - 14, 120, 10, 120);
    let mut scrollbar = SemanticNode::new(8, Role::Button, "Scrollbar", sb_rect);
    scrollbar.actions = vec![String::from("click")];
    tree.add_node(0, scrollbar);

    desktop.set_window_tree(wid, tree).unwrap();
    let _ = desktop.render();

    // 1. Shell Top Bar interactive items -> Hand.
    for rect in [
        desktop.top_bar_overview_rect().unwrap(),
        desktop.workspace_dot_rect(0).unwrap(),
        desktop.top_bar_clock_rect().unwrap(),
        desktop.tray_icon_rect(2).unwrap(),
    ] {
        let (x, y) = rect_center(rect);
        let _ = move_abs(&mut desktop, x, y);
        assert_eq!(desktop.cursor_shape(), CursorShape::Hand);
    }

    // 2. Dock tile -> Hand.
    let dock_tile = desktop.dock_launcher_rect(0).unwrap();
    let (dx, dy) = rect_center(dock_tile);
    let _ = move_abs(&mut desktop, dx, dy);
    assert_eq!(desktop.cursor_shape(), CursorShape::Hand);

    // 3. Window Forge Capsules -> Hand; plain titlebar -> Arrow.
    for (_, rect) in WindowChrome::v5_button_rects(win_bounds, WindowControlsSide::Right, 100) {
        let (bx, by) = rect_center(rect);
        let _ = move_abs(&mut desktop, bx, by);
        assert_eq!(desktop.cursor_shape(), CursorShape::Hand);
    }
    let _ = move_abs(&mut desktop, win_bounds.x + 80, win_bounds.y + 16);
    assert_eq!(desktop.cursor_shape(), CursorShape::Arrow);

    // 4. Client semantic nodes: Button/Link/clickable ListItem -> Hand, TextInput/Doc -> Text.
    let _ = move_abs(&mut desktop, client.x + 50, client.y + 34);
    assert_eq!(desktop.cursor_shape(), CursorShape::Hand);
    assert_eq!(desktop.hovered_node(), Some((wid, 1)));

    let _ = move_abs(&mut desktop, client.x + 170, client.y + 30);
    assert_eq!(desktop.cursor_shape(), CursorShape::Hand);
    assert_eq!(desktop.hovered_node(), Some((wid, 2)));

    let _ = move_abs(&mut desktop, client.x + 80, client.y + 84);
    assert_eq!(desktop.cursor_shape(), CursorShape::Text);
    assert_eq!(desktop.hovered_node(), Some((wid, 3)));

    let _ = move_abs(&mut desktop, client.x + 80, client.y + 126);
    assert_eq!(desktop.cursor_shape(), CursorShape::Hand);
    assert_eq!(desktop.hovered_node(), Some((wid, 4)));

    let _ = move_abs(&mut desktop, client.x + 100, client.y + 200);
    assert_eq!(desktop.cursor_shape(), CursorShape::Text);
    assert_eq!(desktop.hovered_node(), None);

    // 5. Disabled buttons (both struct flag and "disabled" action) -> Arrow, never hovered.
    let _ = move_abs(&mut desktop, client.x + 320, client.y + 34);
    assert_eq!(desktop.cursor_shape(), CursorShape::Arrow);
    assert_eq!(desktop.hovered_node(), None);

    let _ = move_abs(&mut desktop, client.x + 320, client.y + 84);
    assert_eq!(desktop.cursor_shape(), CursorShape::Arrow);
    assert_eq!(desktop.hovered_node(), None);

    // 6. Scrollbar 5px inside right edge -> Hand (NOT ResizeEW!), while 2px outside right edge
    //    hits the 3dp outer resize apron -> ResizeEW and starts resize drag cleanly!
    let sb_x = client.x + sb_rect.x + 3; // 11px inside client right edge; right side is 5px inside bounds
    let sb_y = client.y + sb_rect.y + 30;
    let _ = move_abs(&mut desktop, sb_x, sb_y);
    assert_eq!(desktop.cursor_shape(), CursorShape::Hand);
    assert_eq!(desktop.hovered_node(), Some((wid, 8)));

    let outer_east_x = win_bounds.right() + 1; // 2px outside right border (within 3dp outer apron)
    let outer_east_y = win_bounds.y + 180;
    let _ = move_abs(&mut desktop, outer_east_x, outer_east_y);
    assert_eq!(desktop.cursor_shape(), ResizeEdge::East.cursor_shape());
    let _ = press_left(&mut desktop);
    let _ = move_abs(&mut desktop, outer_east_x + 30, outer_east_y);
    let _ = release_left(&mut desktop);
    assert_eq!(desktop.window(wid).unwrap().bounds.w, win_bounds.w + 30);
}

#[test]
fn hover_pressed_focus_ring_and_caret_render_visually_with_minimal_damage() {
    for theme in [ThemeMode::Dark, ThemeMode::Light] {
        let mut desktop = Desktop::new(1024, 768);
        desktop.set_theme(theme);
        let win_bounds = Rect::new(100, 90, 420, 260);
        let wid = desktop
            .open_window(1, String::from("Settings"), win_bounds)
            .unwrap();
        let client = desktop.window_client_rect(desktop.window(wid).unwrap());
        let btn_rect = Rect::new(24, 24, 120, 34);
        let inp_rect = Rect::new(24, 80, 220, 32);

        let bg = if theme == ThemeMode::Dark {
            Color::rgb(0x1E, 0x26, 0x33)
        } else {
            Color::rgb(0xF8, 0xFA, 0xFC)
        };
        desktop
            .set_window_surface(wid, Surface::new(client.w, client.h, bg))
            .unwrap();

        let mut tree = SemanticTree::for_window("Settings", client);
        let mut btn = SemanticNode::new(1, Role::Button, "Apply", btn_rect);
        btn.actions = vec![String::from("focus"), String::from("click")];
        tree.add_node(0, btn);
        let mut inp = SemanticNode::new(2, Role::TextInput, "Host", inp_rect);
        inp.value = String::from("rust");
        inp.actions = vec![
            String::from("focus"),
            String::from("click"),
            String::from("set_value"),
        ];
        tree.add_node(0, inp);
        desktop.set_window_tree(wid, tree).unwrap();

        // Baseline render with pointer away from button.
        let _ = move_abs(&mut desktop, 10, 10);
        let (surf0, _) = desktop.render();
        let sample_x = client.x + btn_rect.x + 60;
        let sample_y = client.y + btn_rect.y + 17;
        let idle_px = surf0.get_pixel(sample_x, sample_y).unwrap();
        assert_eq!(idle_px, bg);

        // Move into button -> hover state marks ONLY button neighborhood dirty (partial repaint)
        // and renders translucent hover highlight distinct from idle.
        let _ = move_abs(&mut desktop, sample_x - 30, sample_y);
        let (surf_hov, dirty_hov) = desktop.render();
        let hov_px = surf_hov.get_pixel(sample_x, sample_y).unwrap();
        assert_ne!(
            hov_px, idle_px,
            "hover must tint button surface in {theme:?}"
        );
        let dirty_area: u64 = dirty_hov
            .iter()
            .map(|r| u64::from(r.w) * u64::from(r.h))
            .sum();
        assert!(
            dirty_area < u64::from(win_bounds.w) * u64::from(win_bounds.h) / 2,
            "hover transition must dirty only node bounds, got area {dirty_area}"
        );

        // Moving 2px within the SAME hovered button uses cursor-only fast path (0 full renders).
        let full_before = desktop.render_stats().0;
        let _ = move_abs(&mut desktop, sample_x - 28, sample_y);
        let _ = desktop.render();
        assert_eq!(desktop.render_stats().0, full_before);

        // Pressing button renders distinct pressed feedback; dragging outside clears pressed visual!
        let _ = press_left(&mut desktop);
        assert_eq!(desktop.pressed_node(), Some((wid, 1)));
        let (surf_press, _) = desktop.render();
        let press_px = surf_press.get_pixel(sample_x, sample_y).unwrap();
        assert_ne!(
            press_px, hov_px,
            "pressed state must differ visually from hover"
        );
        assert_ne!(press_px, idle_px);

        // Drag off button while holding left button -> pressed visual clears back to idle!
        let _ = move_abs(&mut desktop, client.x + 280, client.y + 180);
        let (surf_off, _) = desktop.render();
        assert_eq!(surf_off.get_pixel(sample_x, sample_y).unwrap(), idle_px);
        let _ = release_left(&mut desktop);
        assert_eq!(desktop.pressed_node(), None);

        // Clicking TextInput focuses it and ALWAYS renders accent focus ring + 2px caret even
        // though mouse click cleared `focus_visible`!
        let accent = desktop.shell_palette().accent;
        let _ = click_at(
            &mut desktop,
            client.x + inp_rect.x + 40,
            client.y + inp_rect.y + 16,
        );
        let _ = move_abs(&mut desktop, 10, 10); // Move cursor out so cursor doesn't overlap input
        let (surf_inp, _) = desktop.render();
        let ring_px = surf_inp
            .get_pixel(
                client.x + inp_rect.x + (inp_rect.w / 2) as i32,
                client.y + inp_rect.y,
            )
            .unwrap();
        assert_eq!(
            ring_px, accent,
            "clicked TextInput must keep accent focus ring"
        );

        // Count accent pixels inside interior of TextInput (the 2px vertical caret).
        let count_caret_pixels = |d: &mut Desktop| -> usize {
            let (s, _) = d.render();
            let mut n = 0usize;
            for y in (client.y + inp_rect.y + 6)..(client.y + inp_rect.bottom() - 6) {
                for x in (client.x + inp_rect.x + 6)..(client.x + inp_rect.right() - 6) {
                    if s.get_pixel(x, y) == Some(accent) {
                        n += 1;
                    }
                }
            }
            n
        };
        let caret_on_px = count_caret_pixels(&mut desktop);
        assert!(
            caret_on_px >= 16,
            "visible 2px caret must draw accent pixels, got {caret_on_px}"
        );

        // Advance clock by 530ms -> caret blinks OFF cleanly!
        assert!(desktop.sync_clock_ms(530));
        let caret_off_px = count_caret_pixels(&mut desktop);
        assert_eq!(caret_off_px, 0, "caret must blink off at 530ms");

        // Advance to 1060ms -> caret blinks back ON!
        assert!(desktop.sync_clock_ms(1_060));
        assert_eq!(count_caret_pixels(&mut desktop), caret_on_px);

        // With reduced_motion enabled, caret never blinks off.
        desktop.set_reduced_motion(true);
        assert!(!desktop.sync_clock_ms(1_590));
        assert_eq!(count_caret_pixels(&mut desktop), caret_on_px);
    }
}

#[test]
fn mouse_up_click_drag_off_cancel_file_drop_and_client_double_click() {
    let mut desktop = Desktop::new(1280, 800);
    let w_files = desktop
        .open_window(1, String::from("Files"), Rect::new(40, 80, 420, 320))
        .unwrap();
    let w_editor = desktop
        .open_window(2, String::from("Editor"), Rect::new(540, 80, 420, 320))
        .unwrap();
    desktop.activate_window(w_files).unwrap();
    let client = desktop.window_client_rect(desktop.window(w_files).unwrap());

    let mut tree = SemanticTree::for_window("Files", client);
    let mut btn = SemanticNode::new(10, Role::Button, "Open", Rect::new(20, 20, 110, 30));
    btn.actions = vec![String::from("focus"), String::from("click")];
    tree.add_node(0, btn);

    let mut file_row = SemanticNode::new(11, Role::Button, "note.txt", Rect::new(20, 70, 180, 28));
    file_row.href = String::from("/work/note.txt");
    file_row.actions = vec![
        String::from("focus"),
        String::from("click"),
        String::from("drag_file"),
    ];
    tree.add_node(0, file_row);
    desktop.set_window_tree(w_files, tree).unwrap();

    // 1. Mouse-down emits focus, NOT click; mouse-up inside emits click.
    desktop.sync_clock_ms(1_000);
    let bx = client.x + 60;
    let by = client.y + 35;
    let _ = move_abs(&mut desktop, bx, by);
    let down = press_left(&mut desktop);
    assert!(down.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.window_id == w_files && ev.node_id == 10 && ev.action == "focus"
    )));
    assert!(!down.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.action == "click"
    )));
    let up = release_left(&mut desktop);
    assert!(up.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.window_id == w_files && ev.node_id == 10 && ev.action == "click"
    )));
    assert!(!up.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.action == "double_click"
    )));

    // 2. Rapid second click (<= 400ms, <= 6px) emits BOTH "click" and "double_click" with cx,cy!
    desktop.sync_clock_ms(1_250);
    let dbl = click_at(&mut desktop, bx + 2, by - 1);
    assert!(dbl.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.window_id == w_files && ev.node_id == 10 && ev.action == "click"
    )));
    assert!(dbl.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.window_id == w_files && ev.node_id == 10 && ev.action == "double_click" && ev.arg == "62,34"
    )));

    // 3. Immediate third click does NOT fire a second double_click.
    desktop.sync_clock_ms(1_350);
    let triple = click_at(&mut desktop, bx + 2, by - 1);
    assert!(!triple.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.action == "double_click"
    )));

    // 4. Drag-off cancel: press inside button, drag outside, release -> ZERO click emitted!
    desktop.sync_clock_ms(2_000);
    let _ = move_abs(&mut desktop, bx, by);
    let _ = press_left(&mut desktop);
    let _ = move_abs(&mut desktop, client.x + 280, client.y + 180);
    let cancel_up = release_left(&mut desktop);
    assert!(!cancel_up.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.action == "click"
    )));

    // 5. FileDrop drag >= 8px emits ONLY "drop_file" on target window, NEVER double-firing "click"!
    let fx = client.x + 80;
    let fy = client.y + 84;
    let _ = move_abs(&mut desktop, fx, fy);
    let fdown = press_left(&mut desktop);
    assert!(!fdown.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.action == "click"
    )));
    let _ = move_abs(&mut desktop, 640, 200);
    assert_eq!(desktop.file_drag_active(), Some("/work/note.txt"));
    let fdrop = release_left(&mut desktop);
    assert!(fdrop.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.window_id == w_editor && ev.action == "drop_file" && ev.arg == "/work/note.txt"
    )));
    assert!(!fdrop.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.window_id == w_files && ev.action == "click"
    )));
}

#[test]
fn text_input_real_caret_editing_navigation_delete_paste_and_ctrl_a() {
    let mut desktop = Desktop::new(800, 600);
    let wid = desktop
        .open_window(1, String::from("Editor"), Rect::new(40, 60, 420, 240))
        .unwrap();
    let client = desktop.window_client_rect(desktop.window(wid).unwrap());

    let mut tree = SemanticTree::for_window("Editor", client);
    let mut inp = SemanticNode::new(1, Role::TextInput, "Query", Rect::new(16, 16, 260, 30));
    inp.focused = true;
    inp.actions = vec![
        String::from("focus"),
        String::from("click"),
        String::from("set_value"),
    ];
    tree.add_node(0, inp);
    desktop.set_window_tree(wid, tree).unwrap();
    assert_eq!(desktop.text_caret(), Some((wid, 1, 0)));

    // Type "abef", move Left twice (caret = 2), insert "cd" -> "abcdef" at caret 4!
    for key in [KEY_A, KEY_B, KEY_E, KEY_F] {
        let _ = tap_key(&mut desktop, key);
    }
    assert_eq!(
        desktop.window(wid).unwrap().tree.get(1).unwrap().value,
        "abef"
    );
    assert_eq!(desktop.text_caret(), Some((wid, 1, 4)));

    let _ = tap_key(&mut desktop, KEY_LEFT);
    let _ = tap_key(&mut desktop, KEY_LEFT);
    assert_eq!(desktop.text_caret(), Some((wid, 1, 2)));

    for key in [KEY_C, KEY_D] {
        let _ = tap_key(&mut desktop, key);
    }
    assert_eq!(
        desktop.window(wid).unwrap().tree.get(1).unwrap().value,
        "abcdef"
    );
    assert_eq!(desktop.text_caret(), Some((wid, 1, 4)));

    // Delete removes char AT caret ('e'), leaving "abcdf" at caret 4.
    let del = tap_key(&mut desktop, KEY_DELETE);
    assert!(del.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.node_id == 1 && ev.action == "set_value" && ev.arg == "abcdf"
    )));
    assert_eq!(desktop.text_caret(), Some((wid, 1, 4)));

    // Home -> caret 0; Right -> caret 1; Backspace deletes 'a' -> "bcdf" at caret 0.
    let _ = tap_key(&mut desktop, KEY_HOME);
    assert_eq!(desktop.text_caret(), Some((wid, 1, 0)));
    let _ = tap_key(&mut desktop, KEY_RIGHT);
    assert_eq!(desktop.text_caret(), Some((wid, 1, 1)));
    let _ = tap_key(&mut desktop, KEY_BACKSPACE);
    assert_eq!(
        desktop.window(wid).unwrap().tree.get(1).unwrap().value,
        "bcdf"
    );
    assert_eq!(desktop.text_caret(), Some((wid, 1, 0)));

    // End -> caret 4; Left -> caret 3; Ctrl+V inserts clipboard at caret 3!
    let _ = tap_key(&mut desktop, KEY_END);
    assert_eq!(desktop.text_caret(), Some((wid, 1, 4)));
    let _ = tap_key(&mut desktop, KEY_LEFT);
    desktop.set_clipboard("XY");
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTCTRL,
        pressed: true,
    });
    let _ = tap_key(&mut desktop, KEY_V);
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTCTRL,
        pressed: false,
    });
    assert_eq!(
        desktop.window(wid).unwrap().tree.get(1).unwrap().value,
        "bcdXYf"
    );
    assert_eq!(desktop.text_caret(), Some((wid, 1, 5)));

    // Ctrl+A selects all; typing 'a' replaces entire buffer cleanly with "a" at caret 1!
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTCTRL,
        pressed: true,
    });
    let _ = tap_key(&mut desktop, KEY_A);
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTCTRL,
        pressed: false,
    });
    let _ = tap_key(&mut desktop, KEY_A);
    assert_eq!(desktop.window(wid).unwrap().tree.get(1).unwrap().value, "a");
    assert_eq!(desktop.text_caret(), Some((wid, 1, 1)));
}

#[test]
fn empty_space_blur_disabled_skip_and_hidpi_window_client_rect() {
    let mut desktop = Desktop::new(1280, 800);
    desktop.set_scale_pct(150).unwrap();
    let bounds = Rect::new(100, 80, 480, 320);
    let wid = desktop
        .open_window(1, String::from("HiDPI"), bounds)
        .unwrap();

    // Floating scaled client_rect uses 51px (34dp * 1.5) titlebar + 1px side/bottom borders.
    let c_float = desktop.window_client_rect(desktop.window(wid).unwrap());
    assert_eq!(c_float.x, bounds.x + 1);
    assert_eq!(c_float.y, bounds.y + 51);
    assert_eq!(c_float.w, bounds.w - 2);
    assert_eq!(c_float.h, bounds.h - 52);

    // blit_window_surface_rect & present_surface_zero_copy honor scaled client_rect!
    let tile = vec![0xFF22_4466u32; (c_float.w * 4) as usize];
    assert_eq!(
        desktop.blit_window_surface_rect(wid, 0, 0, c_float.w, 4, &tile, true),
        Ok(())
    );
    let surf = desktop
        .window(wid)
        .unwrap()
        .client_surface
        .as_ref()
        .unwrap();
    assert_eq!((surf.width(), surf.height()), (c_float.w, c_float.h));

    // Build tree with enabled input, disabled button, enabled button, and empty space.
    let mut tree = SemanticTree::for_window("HiDPI", c_float);
    let mut inp = SemanticNode::new(1, Role::TextInput, "Name", Rect::new(16, 16, 180, 28));
    inp.focused = true;
    inp.actions = vec![String::from("focus"), String::from("set_value")];
    tree.add_node(0, inp);
    let mut dis = SemanticNode::new(2, Role::Button, "Disabled", Rect::new(16, 56, 120, 28));
    dis.disabled = true;
    dis.actions = vec![String::from("focus"), String::from("click")];
    tree.add_node(0, dis);
    let mut ok = SemanticNode::new(3, Role::Button, "OK", Rect::new(16, 96, 120, 28));
    ok.actions = vec![String::from("focus"), String::from("click")];
    tree.add_node(0, ok);
    desktop.set_window_tree(wid, tree).unwrap();

    // Tab skips disabled button (1 -> 3 -> 1), and dispatch_action rejects disabled node!
    let _ = tap_key(&mut desktop, KEY_TAB);
    assert_eq!(desktop.window(wid).unwrap().tree.focused_node(), Some(3));
    let _ = tap_key(&mut desktop, KEY_TAB);
    assert_eq!(desktop.window(wid).unwrap().tree.focused_node(), Some(1));
    assert!(desktop.dispatch_action(wid, 2, "click", "").is_err());

    // Clicking disabled button hits empty space instead, blurring input 1 and emitting focus_changed("0")!
    let blur_out = click_at(&mut desktop, c_float.x + 50, c_float.y + 68);
    assert_eq!(desktop.window(wid).unwrap().tree.focused_node(), None);
    assert_eq!(desktop.text_caret(), None);
    assert!(blur_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.window_id == wid && ev.node_id == 0 && ev.action == "focus_changed" && ev.arg == "0"
    )));

    // Clicking empty space again while already unfocused emits NO duplicate focus_changed.
    let blur_again = click_at(&mut desktop, c_float.x + 300, c_float.y + 180);
    assert!(!blur_again.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.action == "focus_changed"
    )));

    // Maximized window drops 1px side/bottom border inset at 150% scale!
    let work = desktop.work_area();
    desktop.toggle_maximize_window(wid).unwrap();
    let c_max = desktop.window_client_rect(desktop.window(wid).unwrap());
    assert_eq!(c_max, Rect::new(work.x, work.y + 51, work.w, work.h - 51));
}
