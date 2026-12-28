// SPDX-License-Identifier: Apache-2.0
//! Keyboard activation of focused semantic controls.

use rustic_ui::input::{KEY_ENTER, KEY_SPACE};
use rustic_ui::{Desktop, DesktopOutcome, InputEvent, Rect, Role, SemanticNode, SemanticTree};

#[test]
fn enter_and_space_press_the_focused_control() {
    let mut desktop = Desktop::new(640, 480);
    let wid = desktop
        .open_window(1, "Form".into(), Rect::new(20, 20, 300, 200))
        .expect("window");
    let mut tree = SemanticTree::for_window("Form", Rect::new(0, 0, 296, 172));
    let mut add = |role, y| {
        let mut node = SemanticNode::new(0, role, "Control", Rect::new(10, y, 100, 24));
        node.actions = vec!["focus".into(), "click".into()];
        tree.add_node(0, node)
    };
    let button = add(Role::Button, 10);
    let link = add(Role::Link, 40);
    let input = add(Role::TextInput, 70);
    desktop.set_window_tree(wid, tree).expect("tree");

    let mut press = |node, code| {
        desktop
            .dispatch_action(wid, node, "focus", "")
            .expect("focus");
        let out = desktop.handle_input(InputEvent::Key {
            code,
            pressed: true,
        });
        out.into_iter()
            .filter_map(|o| match o {
                DesktopOutcome::Action(ev) if ev.node_id == node => Some(ev.action),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    for (node, code) in [
        (button, KEY_ENTER),
        (button, KEY_SPACE),
        (link, KEY_ENTER),
        (link, KEY_SPACE),
    ] {
        assert_eq!(press(node, code), ["click"], "node {node} key {code}");
    }
    // Text fields keep Space as text and Enter as submit.
    assert!(!press(input, KEY_SPACE).contains(&"click".to_string()));
    assert_eq!(press(input, KEY_ENTER), ["submit"]);
}
