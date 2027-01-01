// SPDX-License-Identifier: Apache-2.0
//! Regression test suite for Desktop v6 P0 functional fixes and P1 UX/UI polish:
//! (a) `TextFieldState` `"self_caret"` password typing >1 char + arrows/selection/click/drag/multi-click
//! (b) `SliderRow` click + drag coordinate forwarding
//! (c) 2x HiDPI (`2560x1600`, `display_scale = 2`) menus, Volume popup, Mission Control, toasts,
//!     Quick Access Drawer (knob hitbox fit), Snap Picker, and min-window-size bounds
//! (d) `Alabaster -> Obsidian` theme pack switch restoring `ThemeMode::Dark`
//! (f) `F2`/`F5`, `Ctrl+Shift+{N,T,W,C}`, `Ctrl+Tab`/`Ctrl+Shift+Tab`, `Ctrl+{U,E,G,+,-,0}`,
//!     `Alt+Left`/`Alt+Right`, and `"tab_capture"` routing
//! plus Notification Center scroll & per-item dismiss `×`, overlay hover dirty optimization,
//! and live Hung-App graceful close wiring with safe `Wait` focus.

use rustic_ui::compositor::{
    HUNG_APP_TIMEOUT_MS, HungAppButton, QuickDrawerTab, ShellConfig, ThemePack,
};
use rustic_ui::input::{
    KEY_0, KEY_A, KEY_BACKSPACE, KEY_C, KEY_DELETE, KEY_DOWN, KEY_E, KEY_END, KEY_ENTER, KEY_EQUAL,
    KEY_F2, KEY_F5, KEY_G, KEY_HOME, KEY_LEFT, KEY_LEFTALT, KEY_LEFTCTRL, KEY_LEFTMETA,
    KEY_LEFTSHIFT, KEY_MINUS, KEY_N, KEY_P, KEY_RIGHT, KEY_S, KEY_T, KEY_TAB, KEY_U, KEY_UP, KEY_V,
    KEY_W, KEY_X,
};
use rustic_ui::{
    ABS_MAX, ActionEvent, Color, Desktop, DesktopOutcome, InputEvent, MouseButton, Rect, Role,
    SemanticNode, SemanticTree, ShellOverlayKind, Surface, ThemeMode, WindowChrome,
    WindowControlsSide,
};

fn move_abs_px(desktop: &mut Desktop, px: i32, py: i32) -> Vec<DesktopOutcome> {
    let max_x = desktop.width().saturating_sub(1).max(1) as u64;
    let max_y = desktop.height().saturating_sub(1).max(1) as u64;
    let x_norm = ((px.max(0) as u64 * u64::from(ABS_MAX) + max_x / 2) / max_x)
        .min(u64::from(ABS_MAX)) as u16;
    let y_norm = ((py.max(0) as u64 * u64::from(ABS_MAX) + max_y / 2) / max_y)
        .min(u64::from(ABS_MAX)) as u16;
    desktop.handle_input(InputEvent::PointerMoveAbs { x_norm, y_norm })
}

fn click_px(desktop: &mut Desktop, px: i32, py: i32) -> Vec<DesktopOutcome> {
    let mut out = move_abs_px(desktop, px, py);
    out.extend(desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    }));
    out.extend(desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    }));
    out
}

fn click_center(desktop: &mut Desktop, r: Rect) -> Vec<DesktopOutcome> {
    click_px(desktop, r.x + (r.w / 2) as i32, r.y + (r.h / 2) as i32)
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

fn chord(desktop: &mut Desktop, mods: &[u16], key: u16) -> Vec<DesktopOutcome> {
    let mut out = Vec::new();
    for &m in mods {
        out.extend(desktop.handle_input(InputEvent::Key {
            code: m,
            pressed: true,
        }));
    }
    out.extend(tap_key(desktop, key));
    for &m in mods.iter().rev() {
        out.extend(desktop.handle_input(InputEvent::Key {
            code: m,
            pressed: false,
        }));
    }
    out
}

fn actions_of(outcomes: &[DesktopOutcome]) -> Vec<(&str, &str)> {
    outcomes
        .iter()
        .filter_map(|o| match o {
            DesktopOutcome::Action(ActionEvent { action, arg, .. }) => {
                Some((action.as_str(), arg.as_str()))
            }
            _ => None,
        })
        .collect()
}

#[test]
fn self_caret_password_field_typing_arrows_selection_click_drag_multiclick_no_wipe() {
    let mut desktop = Desktop::new(1280, 800);
    let wid = desktop
        .open_window(10, String::from("Login"), Rect::new(200, 120, 480, 320))
        .unwrap();
    let client = desktop.window_client_rect(desktop.window(wid).unwrap());

    let mut root = SemanticNode::new(
        0,
        Role::Window,
        "Login",
        Rect::new(0, 0, client.w, client.h),
    );
    root.children = vec![10];
    let mut pass = SemanticNode::new(10, Role::TextInput, "Password", Rect::new(40, 80, 300, 36));
    pass.focused = true;
    pass.value = String::new(); // TextFieldState::password keeps semantic value empty!
    pass.actions = [
        "focus",
        "click",
        "double_click",
        "triple_click",
        "drag",
        "set_value",
        "submit",
        "paste",
        "select_all",
        "password",
        "self_caret",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    desktop
        .set_window_tree(
            wid,
            SemanticTree {
                root: 0,
                nodes: vec![root, pass],
            },
        )
        .unwrap();

    // 1. Typing >1 char emits `"text"` per character and NEVER emits `"set_value"` or mutates node.value.
    let mut typed = Vec::new();
    for code in [KEY_P, KEY_A, KEY_S, KEY_S] {
        typed.extend(tap_key(&mut desktop, code));
    }
    let typed_acts = actions_of(&typed);
    assert_eq!(
        typed_acts,
        vec![("text", "p"), ("text", "a"), ("text", "s"), ("text", "s")]
    );
    assert_eq!(
        desktop.window(wid).unwrap().tree.get(10).unwrap().value,
        "",
        "self_caret password input must never mutate compositor node.value"
    );

    // 2. Navigation/editing keys preserve Ctrl+ and Shift+ modifiers for TextFieldState::handle_key_combo.
    assert_eq!(
        actions_of(&tap_key(&mut desktop, KEY_LEFT)),
        vec![("key", "Left")]
    );
    assert_eq!(
        actions_of(&chord(&mut desktop, &[KEY_LEFTSHIFT], KEY_LEFT)),
        vec![("key", "Shift+Left")]
    );
    assert_eq!(
        actions_of(&chord(&mut desktop, &[KEY_LEFTCTRL], KEY_LEFT)),
        vec![("key", "Ctrl+Left")]
    );
    assert_eq!(
        actions_of(&chord(
            &mut desktop,
            &[KEY_LEFTCTRL, KEY_LEFTSHIFT],
            KEY_RIGHT
        )),
        vec![("key", "Ctrl+Shift+Right")]
    );
    assert_eq!(
        actions_of(&chord(&mut desktop, &[KEY_LEFTSHIFT], KEY_HOME)),
        vec![("key", "Shift+Home")]
    );
    assert_eq!(
        actions_of(&chord(&mut desktop, &[KEY_LEFTSHIFT], KEY_END)),
        vec![("key", "Shift+End")]
    );
    assert_eq!(
        actions_of(&chord(&mut desktop, &[KEY_LEFTCTRL], KEY_BACKSPACE)),
        vec![("key", "Ctrl+Backspace")]
    );
    assert_eq!(
        actions_of(&chord(&mut desktop, &[KEY_LEFTCTRL], KEY_DELETE)),
        vec![("key", "Ctrl+Delete")]
    );
    assert_eq!(
        actions_of(&tap_key(&mut desktop, KEY_UP)),
        vec![("key", "Up")]
    );
    assert_eq!(
        actions_of(&tap_key(&mut desktop, KEY_DOWN)),
        vec![("key", "Down")]
    );

    // 3. Ctrl+A, Ctrl+V, Enter; Ctrl+C/Ctrl+X on password field must NOT leak secret into clipboard.
    assert_eq!(
        actions_of(&chord(&mut desktop, &[KEY_LEFTCTRL], KEY_A)),
        vec![("select_all", "")]
    );
    desktop.set_clipboard("safe-clip");
    let c_out = chord(&mut desktop, &[KEY_LEFTCTRL], KEY_C);
    let x_out = chord(&mut desktop, &[KEY_LEFTCTRL], KEY_X);
    assert!(actions_of(&c_out).is_empty());
    assert!(actions_of(&x_out).is_empty());
    assert_eq!(desktop.clipboard(), "safe-clip");
    assert_eq!(
        actions_of(&chord(&mut desktop, &[KEY_LEFTCTRL], KEY_V)),
        vec![("paste", "safe-clip")]
    );
    assert_eq!(
        actions_of(&tap_key(&mut desktop, KEY_ENTER)),
        vec![("submit", "")]
    );

    // 4. Pointer click, drag, double-click, and triple-click coordinate forwarding.
    let ix = client.x + 100;
    let iy = client.y + 96;
    let _ = move_abs_px(&mut desktop, ix, iy);
    let down = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    assert!(
        actions_of(&down)
            .iter()
            .any(|&(a, arg)| a == "click" && arg.contains(',')),
        "expected click with coords, got {down:?}"
    );
    let drag = move_abs_px(&mut desktop, ix + 48, iy);
    assert!(
        actions_of(&drag)
            .iter()
            .any(|&(a, arg)| a == "drag" && arg.contains(',')),
        "expected drag with coords, got {drag:?}"
    );
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });

    // Double-click and triple-click sequence within 450ms window.
    desktop.sync_clock_ms(1_000);
    let c1 = click_px(&mut desktop, ix + 10, iy);
    assert!(actions_of(&c1).iter().any(|&(a, _)| a == "click"));
    desktop.sync_clock_ms(1_120);
    let c2 = click_px(&mut desktop, ix + 10, iy);
    assert!(
        actions_of(&c2)
            .iter()
            .any(|&(a, arg)| a == "double_click" && arg.contains(',')),
        "expected double_click on 2nd click, got {c2:?}"
    );
    desktop.sync_clock_ms(1_240);
    let c3 = click_px(&mut desktop, ix + 10, iy);
    assert!(
        actions_of(&c3)
            .iter()
            .any(|&(a, arg)| a == "triple_click" && arg.contains(',')),
        "expected triple_click on 3rd click, got {c3:?}"
    );
}

#[test]
fn slider_row_click_and_drag_forwards_coordinates() {
    let mut desktop = Desktop::new(1280, 800);
    let wid = desktop
        .open_window(11, String::from("Settings"), Rect::new(160, 100, 640, 420))
        .unwrap();
    let client = desktop.window_client_rect(desktop.window(wid).unwrap());

    let mut root = SemanticNode::new(
        0,
        Role::Window,
        "Settings",
        Rect::new(0, 0, client.w, client.h),
    );
    root.children = vec![42];
    let mut slider = SemanticNode::new(
        42,
        Role::from_str("slider").expect("slider role maps to Button"),
        "Brightness",
        Rect::new(180, 120, 240, 32),
    );
    slider.actions = vec![
        String::from("click"),
        String::from("drag"),
        String::from("set_value"),
    ];
    desktop
        .set_window_tree(
            wid,
            SemanticTree {
                root: 0,
                nodes: vec![root, slider],
            },
        )
        .unwrap();

    let sx = client.x + 220;
    let sy = client.y + 136;
    let _ = move_abs_px(&mut desktop, sx, sy);
    let down = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    assert!(
        down.iter().any(|o| matches!(
            o,
            DesktopOutcome::Action(ActionEvent { node_id: 42, action, arg, .. })
                if action == "click" && arg.contains(',')
        )),
        "SliderRow press must emit click with coords: {down:?}"
    );

    let drag = move_abs_px(&mut desktop, sx + 90, sy);
    assert!(
        drag.iter().any(|o| matches!(
            o,
            DesktopOutcome::Action(ActionEvent { node_id: 42, action, arg, .. })
                if action == "drag" && arg.contains(',')
        )),
        "SliderRow drag must emit drag with coords: {drag:?}"
    );

    let up = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });
    assert!(
        !actions_of(&up).iter().any(|&(a, _)| a == "double_click"),
        "releasing after slider drag must not trigger double_click"
    );
}

#[test]
fn hidpi_2x_menus_overview_toasts_drawer_snap_picker_and_min_window_size() {
    let mut desktop = Desktop::new_hidpi(2560, 1600, 2);
    assert_eq!(desktop.chrome_scale_pct(), 200);
    desktop.set_status_text("14:30");
    let _ = desktop.render();

    // 1. Desktop Context Menu scales 2x (`184dp * 2 = 368px` wide, `28dp * 2 = 56px` rows).
    let _ = move_abs_px(&mut desktop, 600, 400);
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Right,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Right,
        pressed: false,
    });
    let _ = desktop.render();
    // At 2x scale, menu x=600..968, row 0 is y=408..464, row 1 ("New Files Window") is y=464..520.
    // Clicking at x=850 (strictly outside 1x 184px menu width!) inside row 1 must hit item 1!
    let menu_out = click_px(&mut desktop, 850, 490);
    assert!(
        menu_out
            .iter()
            .any(|o| matches!(o, DesktopOutcome::LaunchRequested(_))),
        "2x desktop context menu must accept click at 2x-scaled width/row offset: {menu_out:?}"
    );

    // 2. Volume popup scales 2x (`220dp * 2 = 440px`).
    let vol_tray = desktop.tray_icon_rect(2).expect("volume tray icon");
    let _ = click_center(&mut desktop, vol_tray);
    let vol_rect = desktop.volume_popup_rect().expect("volume popup open");
    assert!(
        vol_rect.w >= 420 && vol_rect.h >= 190,
        "2x volume popup must scale cleanly: {vol_rect:?}"
    );
    let _ = desktop.render();

    // 3. Quick Access Drawer scales 2x and Focus tab volume slider height >= 64px (fits 32px knob!).
    desktop.set_reduced_motion(true);
    desktop.set_shell_overlay(ShellOverlayKind::QuickAccessDrawer);
    desktop.set_drawer_tab(QuickDrawerTab::Focus);
    let drawer = desktop.quick_drawer_rect().expect("drawer rect");
    assert!(
        drawer.w >= 660,
        "2x Quick Access Drawer must be >= 660px wide, got {}",
        drawer.w
    );
    let vol_slider = desktop
        .quick_drawer_item_rect("vol_slider")
        .expect("drawer vol_slider");
    assert!(
        vol_slider.h >= 64,
        "2x Focus tab volume slider must be >= 64px tall (32dp * 2) so knob never overflows: {vol_slider:?}"
    );
    let _ = desktop.render();

    // 4. Snap Layouts Picker scales 2x (`248dp * 2 = 496px`).
    let wid = desktop
        .open_window(20, String::from("Files"), Rect::new(300, 200, 960, 640))
        .unwrap();
    let client = desktop.window_client_rect(desktop.window(wid).unwrap());
    desktop
        .set_window_surface(
            wid,
            Surface::new(client.w, client.h, Color::rgb(0x28, 0x34, 0x48)),
        )
        .unwrap();
    desktop.set_shell_overlay(ShellOverlayKind::SnapLayoutsPicker);
    let picker = desktop.snap_picker_rect().expect("snap picker rect");
    assert!(
        picker.w >= 480 && picker.h >= 310,
        "2x Snap Layouts Picker must scale cleanly: {picker:?}"
    );
    let _ = desktop.render();

    // 5. Mission Control scales 2x and positions workspace cards cleanly below the 2x top bar.
    desktop.set_shell_overlay(ShellOverlayKind::MissionControl);
    let top_bar = desktop.top_bar_rect().expect("top bar");
    let ws0 = desktop.overview_workspace_rect(0).expect("ws0 card");
    assert!(
        ws0.y >= top_bar.bottom() + 24,
        "2x Mission Control workspace strip must sit cleanly below top bar (ws0.y={}, top_bar.bottom={})",
        ws0.y,
        top_bar.bottom()
    );
    let _ = desktop.render();
    desktop.set_shell_overlay(ShellOverlayKind::None);

    // 6. Floating toasts render cleanly at 2x without panic or under-scaling.
    desktop.push_notification(
        String::from("System Update"),
        String::from("Ready to install on 2x HiDPI"),
    );
    let _ = desktop.render();

    // 7. Minimum window size scales 2x (`160x100 dp` -> `320x200 px`).
    desktop.resize_window(wid, 100, 80).unwrap();
    let resized = desktop.window(wid).unwrap().bounds;
    assert_eq!(
        (resized.w, resized.h),
        (320, 200),
        "2x HiDPI min window size must clamp to 320x200 px"
    );
}

#[test]
fn alabaster_to_obsidian_theme_pack_switch_updates_dark_mode() {
    let mut desktop = Desktop::new(1280, 800);
    assert_eq!(desktop.theme(), ThemeMode::Dark);

    let mut cfg = ShellConfig {
        theme_pack: ThemePack::Alabaster,
        ..ShellConfig::default()
    };
    desktop.set_shell_config(cfg);
    assert_eq!(desktop.theme(), ThemeMode::Light);
    assert!(desktop.shell_palette().is_light());

    // Switching explicitly back from Alabaster -> Obsidian MUST restore ThemeMode::Dark.
    cfg.theme_pack = ThemePack::Obsidian;
    desktop.set_shell_config(cfg);
    assert_eq!(desktop.theme(), ThemeMode::Dark);
    assert!(!desktop.shell_palette().is_light());
}

#[test]
fn f2_f5_ctrl_shift_shortcuts_ctrl_tab_alt_arrows_and_tab_capture() {
    let mut desktop = Desktop::new(1280, 800);
    let orig = Rect::new(200, 120, 640, 420);
    let wid = desktop
        .open_window(30, String::from("Terminal"), orig)
        .unwrap();
    let client = desktop.window_client_rect(desktop.window(wid).unwrap());

    let mut root = SemanticNode::new(
        0,
        Role::Window,
        "Terminal",
        Rect::new(0, 0, client.w, client.h),
    );
    root.children = vec![1, 2];
    let mut term = SemanticNode::new(1, Role::Document, "Term", Rect::new(0, 0, client.w, 300));
    term.focused = true;
    term.actions = vec![String::from("key"), String::from("click")];
    let mut input = SemanticNode::new(2, Role::TextInput, "Cmd", Rect::new(0, 310, 300, 32));
    input.actions = vec![
        String::from("focus"),
        String::from("self_caret"),
        String::from("tab_capture"),
    ];
    desktop
        .set_window_tree(
            wid,
            SemanticTree {
                root: 0,
                nodes: vec![root, term, input],
            },
        )
        .unwrap();

    // F2 and F5 dispatch as `"key"` `"F2"` / `"F5"`.
    assert_eq!(
        actions_of(&tap_key(&mut desktop, KEY_F2)),
        vec![("key", "F2")]
    );
    assert_eq!(
        actions_of(&tap_key(&mut desktop, KEY_F5)),
        vec![("key", "F5")]
    );

    // Ctrl+Shift+{N,T,W,C} preserve Shift and emit `"shortcut"`.
    assert_eq!(
        actions_of(&chord(&mut desktop, &[KEY_LEFTCTRL, KEY_LEFTSHIFT], KEY_N)),
        vec![("shortcut", "ctrl+shift+n")]
    );
    assert_eq!(
        actions_of(&chord(&mut desktop, &[KEY_LEFTCTRL, KEY_LEFTSHIFT], KEY_T)),
        vec![("shortcut", "ctrl+shift+t")]
    );
    assert_eq!(
        actions_of(&chord(&mut desktop, &[KEY_LEFTCTRL, KEY_LEFTSHIFT], KEY_W)),
        vec![("shortcut", "ctrl+shift+w")]
    );
    assert_eq!(
        actions_of(&chord(&mut desktop, &[KEY_LEFTCTRL, KEY_LEFTSHIFT], KEY_C)),
        vec![("shortcut", "ctrl+shift+c")]
    );

    // Ctrl+Tab and Ctrl+Shift+Tab forward as `"shortcut"` (never focus-cycled!).
    assert_eq!(
        actions_of(&chord(&mut desktop, &[KEY_LEFTCTRL], KEY_TAB)),
        vec![("shortcut", "ctrl+tab")]
    );
    assert_eq!(
        actions_of(&chord(
            &mut desktop,
            &[KEY_LEFTCTRL, KEY_LEFTSHIFT],
            KEY_TAB
        )),
        vec![("shortcut", "ctrl+shift+tab")]
    );

    // Ctrl+{U,E,G,+, -,0} forward as `"shortcut"`.
    assert_eq!(
        actions_of(&chord(&mut desktop, &[KEY_LEFTCTRL], KEY_U)),
        vec![("shortcut", "ctrl+u")]
    );
    assert_eq!(
        actions_of(&chord(&mut desktop, &[KEY_LEFTCTRL], KEY_E)),
        vec![("shortcut", "ctrl+e")]
    );
    assert_eq!(
        actions_of(&chord(&mut desktop, &[KEY_LEFTCTRL], KEY_G)),
        vec![("shortcut", "ctrl+g")]
    );
    assert_eq!(
        actions_of(&chord(&mut desktop, &[KEY_LEFTCTRL], KEY_EQUAL)),
        vec![("shortcut", "ctrl++")]
    );
    assert_eq!(
        actions_of(&chord(&mut desktop, &[KEY_LEFTCTRL], KEY_MINUS)),
        vec![("shortcut", "ctrl+-")]
    );
    assert_eq!(
        actions_of(&chord(&mut desktop, &[KEY_LEFTCTRL], KEY_0)),
        vec![("shortcut", "ctrl+0")]
    );

    // Alt+Left / Alt+Right on a client window forward as `"shortcut"` instead of snapping;
    // Super+Left still snaps the window cleanly.
    assert_eq!(
        actions_of(&chord(&mut desktop, &[KEY_LEFTALT], KEY_LEFT)),
        vec![("shortcut", "alt+left")]
    );
    assert_eq!(
        actions_of(&chord(&mut desktop, &[KEY_LEFTALT], KEY_RIGHT)),
        vec![("shortcut", "alt+right")]
    );
    assert_eq!(desktop.window(wid).unwrap().bounds, orig);

    let _ = chord(&mut desktop, &[KEY_LEFTMETA], KEY_LEFT);
    assert_ne!(
        desktop.window(wid).unwrap().bounds,
        orig,
        "Super+Left must snap window"
    );

    // Focused Role::Document with "key" receives Tab as `"key" "Tab"`.
    assert_eq!(
        actions_of(&tap_key(&mut desktop, KEY_TAB)),
        vec![("key", "Tab")]
    );

    // Focused Role::TextInput with "tab_capture" also receives Tab as `"key" "Tab"` instead of cycling focus!
    let _ = desktop.dispatch_action(wid, 2, "focus", "").unwrap();
    assert_eq!(desktop.window(wid).unwrap().tree.focused_node(), Some(2));
    assert_eq!(
        actions_of(&tap_key(&mut desktop, KEY_TAB)),
        vec![("key", "Tab")]
    );
    assert_eq!(desktop.window(wid).unwrap().tree.focused_node(), Some(2));
}

#[test]
fn notification_center_scrolls_past_four_and_dismisses_individual_item() {
    let mut desktop = Desktop::new(1280, 800);
    desktop.set_reduced_motion(true);
    desktop.set_status_text("14:30");
    for i in 1..=10 {
        desktop.push_notification(format!("Alert {i}"), format!("Body {i}"));
    }
    assert_eq!(desktop.notification_inbox().len(), 10);
    let _ = desktop.render();

    let clk = desktop.clock_rect().expect("clock rect");
    let _ = click_center(&mut desktop, clk);
    assert_eq!(desktop.active_tray_popup(), Some("calendar"));
    let card = desktop.calendar_popup_rect().expect("calendar card");

    // Scroll down by 2 items (negative delta scrolls down per compositor convention).
    let _ = move_abs_px(&mut desktop, card.x + 80, card.y + 120);
    let _ = desktop.handle_input(InputEvent::PointerScroll { delta: -2 });
    assert_eq!(desktop.notification_center_scroll_offset(), 2);
    let _ = desktop.render();

    // Record the title currently at visible row 0 (inbox index 2) and click its dismiss `×`.
    let target_title = desktop.notification_inbox()[2].title.clone();
    let dismiss_r = desktop
        .notification_center_dismiss_rect(0)
        .expect("dismiss rect");
    let _ = click_center(&mut desktop, dismiss_r);
    assert_eq!(desktop.notification_inbox().len(), 9);
    assert!(
        !desktop
            .notification_inbox()
            .iter()
            .any(|n| n.title == target_title),
        "dismissed notification `{target_title}` must be removed from inbox"
    );
}

#[test]
fn overlay_pointer_move_only_marks_dirty_when_hover_target_changes() {
    let mut desktop = Desktop::new(1280, 800);
    desktop.set_reduced_motion(true);
    desktop.set_shell_overlay(ShellOverlayKind::ControlCenter);
    let _ = desktop.render();

    let wifi = desktop.control_center_item_rect("network").expect("wifi");
    let bt = desktop.control_center_item_rect("bluetooth").expect("bt");

    // Moving onto Wi-Fi pill transitions hover None -> Some(wifi): overlay dirtied.
    let _ = move_abs_px(&mut desktop, wifi.x + 8, wifi.y + 8);
    let (_, dirty1) = desktop.render();
    let area1: u64 = dirty1.iter().map(|r| u64::from(r.w) * u64::from(r.h)).sum();
    assert!(area1 > 10_000, "entering pill must repaint overlay");

    // Moving 4px inside the SAME Wi-Fi pill must use cursor fast-path (tiny cursor dirty area only!).
    let _ = move_abs_px(&mut desktop, wifi.x + 12, wifi.y + 10);
    let (_, dirty2) = desktop.render();
    let area2: u64 = dirty2.iter().map(|r| u64::from(r.w) * u64::from(r.h)).sum();
    assert!(
        area2 < 2_000,
        "wiggling inside same Control Center pill must NOT invalidate the shadowed overlay (area={area2})"
    );

    // Moving onto Bluetooth pill transitions hover -> overlay dirtied again.
    let _ = move_abs_px(&mut desktop, bt.x + 8, bt.y + 8);
    let (_, dirty3) = desktop.render();
    let area3: u64 = dirty3.iter().map(|r| u64::from(r.w) * u64::from(r.h)).sum();
    assert!(area3 > 10_000, "changing hovered pill must repaint overlay");
}

#[test]
fn live_graceful_close_triggers_hung_app_modal_with_safe_wait_default() {
    let mut desktop = Desktop::new(1280, 800);
    desktop.set_reduced_motion(true);
    desktop.set_graceful_close_enabled(true);
    // Empty dummy window (no scene / surface, like `ui open DragMe ...`) closes immediately.
    let dummy = desktop
        .open_window(19, String::from("DragMe"), Rect::new(100, 100, 300, 180))
        .unwrap();
    let dummy_close = WindowChrome::v5_button_rects(
        desktop.window(dummy).unwrap().bounds,
        WindowControlsSide::Right,
        100,
    )[2]
    .1;
    let dummy_out = click_center(&mut desktop, dummy_close);
    assert!(
        dummy_out
            .iter()
            .any(|o| matches!(o, DesktopOutcome::WindowClosed(id) if *id == dummy)),
        "empty dummy window without scene must close immediately: {dummy_out:?}"
    );
    assert!(desktop.window(dummy).is_none());

    let wid = desktop
        .open_window(77, String::from("HungApp"), Rect::new(200, 120, 480, 320))
        .unwrap();
    let mut hung_root = SemanticNode::new(0, Role::Window, "HungApp", Rect::new(0, 0, 480, 286));
    hung_root.children = vec![1];
    let hung_body = SemanticNode::new(1, Role::Label, "Body", Rect::new(16, 16, 200, 24));
    desktop
        .set_window_tree(
            wid,
            SemanticTree {
                root: 0,
                nodes: vec![hung_root, hung_body],
            },
        )
        .unwrap();
    let _ = desktop.render();

    // Clicking [X] sends `"close"` gracefully instead of closing immediately.
    let btns = WindowChrome::v5_button_rects(
        desktop.window(wid).unwrap().bounds,
        WindowControlsSide::Right,
        100,
    );
    let close_r = btns[2].1;
    let out = click_center(&mut desktop, close_r);
    assert!(
        out.iter().any(|o| matches!(
            o,
            DesktopOutcome::Action(ActionEvent { window_id, action, .. })
                if *window_id == wid && action == "close"
        )),
        "graceful close must emit Action(close): {out:?}"
    );
    assert!(
        !out.iter()
            .any(|o| matches!(o, DesktopOutcome::WindowClosed(_))),
        "live graceful close must wait for client instead of destroying window immediately"
    );
    assert!(desktop.window(wid).is_some());

    // After HUNG_APP_TIMEOUT_MS without response, modal opens with safe `Wait` default focus.
    let _ = desktop.tick_animations(HUNG_APP_TIMEOUT_MS as u32);
    assert!(desktop.has_hung_app_prompt());
    assert_eq!(desktop.hung_app_focused_button(), Some(HungAppButton::Wait));

    // Pressing Enter immediately activates safe `Wait` (does NOT kill).
    let wait_out = tap_key(&mut desktop, KEY_ENTER);
    assert!(!desktop.has_hung_app_prompt());
    assert!(wait_out.is_empty());
    assert!(desktop.window(wid).is_some());
}
