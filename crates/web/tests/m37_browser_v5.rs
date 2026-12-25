// SPDX-License-Identifier: Apache-2.0
//! Tier-1 tests for M37 Browser v5:
//! - Interactive HTML forms (`checkbox`, `radio`, `<select>`, `<textarea>`, `password`, POST submit)
//! - HTML `<table>` / `<thead>` / `<tbody>` / `<tr>` / `<th>` / `<td>` multi-column grid layout
//! - Whitespace-preserving `<pre>` code blocks, inline `<code>` badges, and `<blockquote>` accent bars

#![forbid(unsafe_code)]

use rustic_web::{ClickOutcome, DrawCmd, HttpMethod, Rgba, WebPage};

#[test]
fn html_table_pre_code_and_blockquote_layout_cleanly() {
    let html = r#"<!DOCTYPE html><html><head><title>M37 Layout</title></head><body>
        <h1>Report</h1>
        <table id="tbl">
            <thead>
                <tr><th id="h_col1">Service</th><th id="h_col2">Status</th><th id="h_col3">Port</th></tr>
            </thead>
            <tbody>
                <tr><td id="r1_c1">net-srv</td><td id="r1_c2">ready</td><td id="r1_c3">443</td></tr>
                <tr><td id="r2_c1">rbus</td><td id="r2_c2">ready</td><td id="r2_c3">0</td></tr>
            </tbody>
        </table>
        <pre id="code_blk">fn main() {
    let x = 42;
}</pre>
        <blockquote id="quote">Capabilities govern every Ring-3 process.</blockquote>
        <p>Use <code>about:downloads</code> to inspect files.</p>
    </body></html>"#;

    let page = WebPage::load("https://fixture.rustic.test:8443/layout", html, 640, 480);
    let dom = page.dom();

    let h1 = page
        .layout()
        .box_for_node(dom.get_element_by_id("h_col1").unwrap())
        .unwrap();
    let h2 = page
        .layout()
        .box_for_node(dom.get_element_by_id("h_col2").unwrap())
        .unwrap();
    let h3 = page
        .layout()
        .box_for_node(dom.get_element_by_id("h_col3").unwrap())
        .unwrap();
    let r1c1 = page
        .layout()
        .box_for_node(dom.get_element_by_id("r1_c1").unwrap())
        .unwrap();
    let r1c2 = page
        .layout()
        .box_for_node(dom.get_element_by_id("r1_c2").unwrap())
        .unwrap();
    let r2c1 = page
        .layout()
        .box_for_node(dom.get_element_by_id("r2_c1").unwrap())
        .unwrap();

    // Columns progress horizontally left-to-right; header cells share row y and height.
    assert!(
        h1.x < h2.x && h2.x < h3.x,
        "table headers must span columns: {h1:?} {h2:?} {h3:?}"
    );
    assert_eq!(h1.y, h2.y);
    assert_eq!(h1.h, h2.h);
    // Body rows align underneath the matching columns and advance vertically.
    assert_eq!(r1c1.x, h1.x);
    assert_eq!(r1c2.x, h2.x);
    assert!(r1c1.y >= h1.y + h1.h as i32);
    assert!(r2c1.y >= r1c1.y + r1c1.h as i32);

    // Table header emits shaded background (#E2E8F0) and cell borders.
    let has_th_bg = page.layout().display_list.iter().any(|cmd| {
        matches!(cmd, DrawCmd::FillRect { color, .. } if *color == Rgba::rgb(0xE2, 0xE8, 0xF0))
    });
    assert!(has_th_bg, "expected shaded <th> header fill");

    // <pre> preserves literal newlines on separate y lines with dark slate background (#182230).
    let has_pre_bg = page.layout().display_list.iter().any(|cmd| {
        matches!(cmd, DrawCmd::FillRect { color, .. } if *color == Rgba::rgb(0x18, 0x22, 0x30))
    });
    assert!(has_pre_bg, "expected dark <pre> background fill");
    let pre_lines: Vec<(i32, &str)> = page
        .layout()
        .display_list
        .iter()
        .filter_map(|cmd| match cmd {
            DrawCmd::DrawText { y, text, .. } | DrawCmd::DrawTextMono { y, text, .. }
                if text.contains("fn main()") || text.contains("let x = 42;") =>
            {
                Some((*y, text.as_str()))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        pre_lines.len(),
        2,
        "expected 2 distinct <pre> lines, got {pre_lines:?}"
    );
    assert!(
        pre_lines[1].0 > pre_lines[0].0,
        "<pre> lines must stack vertically"
    );
    assert!(
        pre_lines[1].1.starts_with("    let x = 42;"),
        "<pre> must preserve leading indentation"
    );

    // <blockquote> emits 4px blue left accent bar.
    let has_quote_bar = page.layout().display_list.iter().any(|cmd| {
        matches!(
            cmd,
            DrawCmd::FillRect { w: 4, color, .. } if *color == Rgba::rgb(59, 130, 246)
        )
    });
    assert!(has_quote_bar, "expected 4px blue <blockquote> accent bar");
}

#[test]
fn interactive_form_controls_toggle_cycle_mask_and_submit_urlencoded_post() {
    let html = r#"<!DOCTYPE html><html><head><title>M37 Form</title></head><body>
        <form method="POST" action="/login">
            <label for="u">User</label><input id="u" name="user" type="text" value="">
            <label for="p">Pass</label><input id="p" name="pass" type="password" value="">
            <label for="b">Bio</label><textarea id="b" name="bio"></textarea>
            <label for="pl">Plan</label>
            <select id="pl" name="plan">
                <option value="free">Free</option>
                <option value="pro">Pro</option>
                <option value="enterprise">Enterprise</option>
            </select>
            <input id="r_a" type="radio" name="tier" value="alpha" checked>
            <input id="r_b" type="radio" name="tier" value="beta">
            <input id="cb" type="checkbox" name="agree" value="yes">
            <button id="go" type="submit">Sign In</button>
        </form>
    </body></html>"#;

    let mut page = WebPage::load("https://fixture.rustic.test:8443/form", html, 640, 480);
    let u_id = page.dom().get_element_by_id("u").unwrap();
    let p_id = page.dom().get_element_by_id("p").unwrap();
    let b_id = page.dom().get_element_by_id("b").unwrap();
    let pl_id = page.dom().get_element_by_id("pl").unwrap();
    let ra_id = page.dom().get_element_by_id("r_a").unwrap();
    let rb_id = page.dom().get_element_by_id("r_b").unwrap();
    let cb_id = page.dom().get_element_by_id("cb").unwrap();
    let go_id = page.dom().get_element_by_id("go").unwrap();

    // Fill text, password, and textarea.
    page.set_value(u_id, "joe").unwrap();
    page.set_value(p_id, "s3cr3t").unwrap();
    page.set_value(b_id, "rustic os").unwrap();

    // Password text must be masked as asterisks in the display list.
    let drawn_text = |p: &WebPage| -> String {
        p.layout()
            .display_list
            .iter()
            .filter_map(|cmd| match cmd {
                DrawCmd::DrawText { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join(" | ")
    };
    let dl1 = drawn_text(&page);
    assert!(!dl1.contains("s3cr3t"), "password plaintext leaked: {dl1}");
    assert!(dl1.contains("******"), "expected masked password: {dl1}");

    // Clicking <select> cycles free -> pro -> enterprise -> free -> pro.
    assert_eq!(page.click(pl_id).unwrap(), ClickOutcome::DomUpdated);
    assert_eq!(page.dom().attr(pl_id, "value"), Some("pro"));
    assert!(
        drawn_text(&page).contains("Pro  v"),
        "expected <select> 'Pro  v' in display list"
    );

    // Clicking radio B checks B and unchecks radio A in the same group.
    assert_eq!(page.click(rb_id).unwrap(), ClickOutcome::DomUpdated);
    assert!(page.dom().attr(rb_id, "checked").is_some());
    assert!(page.dom().attr(ra_id, "checked").is_none());
    assert!(
        drawn_text(&page).contains("(*)"),
        "expected checked radio '(*)' in display list"
    );

    // Clicking checkbox toggles checked ON, then OFF, then ON.
    assert_eq!(page.click(cb_id).unwrap(), ClickOutcome::DomUpdated);
    assert!(page.dom().attr(cb_id, "checked").is_some());
    assert!(
        drawn_text(&page).contains("[x]"),
        "expected checked checkbox '[x]' in display list"
    );
    assert_eq!(page.click(cb_id).unwrap(), ClickOutcome::DomUpdated);
    assert!(page.dom().attr(cb_id, "checked").is_none());
    assert!(
        drawn_text(&page).contains("[ ]"),
        "expected unchecked checkbox '[ ]' in display list"
    );
    assert_eq!(page.click(cb_id).unwrap(), ClickOutcome::DomUpdated);
    assert!(page.dom().attr(cb_id, "checked").is_some());

    // Submit form -> POST application/x-www-form-urlencoded payload with every active control.
    let outcome = page.click(go_id).unwrap();
    let ClickOutcome::Submit(sub) = outcome else {
        panic!("expected ClickOutcome::Submit, got {outcome:?}");
    };
    assert_eq!(sub.method, HttpMethod::Post);
    assert_eq!(sub.url, "https://fixture.rustic.test:8443/login");
    let body = String::from_utf8(sub.body).unwrap();
    assert_eq!(
        body,
        "user=joe&pass=s3cr3t&bio=rustic+os&plan=pro&tier=beta&agree=yes"
    );
}
