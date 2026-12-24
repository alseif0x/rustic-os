// SPDX-License-Identifier: Apache-2.0
//! Tier-1 tests for M39 Browser v6:
//! - External `<link rel="stylesheet" href="...">` URL resolution & live CSS cascade
//! - Crisp 2x anti-aliased scaled typography (`DrawCmd::DrawTextScaled`) for `<h1>` headings

#![forbid(unsafe_code)]

use rustic_web::{DrawCmd, Rgba, WebPage};

#[test]
fn external_stylesheet_urls_resolve_and_apply_cascade_cleanly() {
    let html = r#"<!DOCTYPE html><html><head>
        <title>M39 External CSS</title>
        <link rel="stylesheet" href="/assets/theme.css">
        <link rel="icon" href="/favicon.ico">
        <link rel="STYLESHEET" href="https://fixture.rustic.test:8443/assets/extra.css">
    </head><body>
        <h1 id="hero">RusticOS Web v6</h1>
        <div id="card" class="banner"><p id="note">External CSS active</p></div>
    </body></html>"#;

    let mut page = WebPage::load(
        "https://fixture.rustic.test:8443/docs/index.html",
        html,
        640,
        480,
    );
    assert_eq!(
        page.stylesheet_urls(),
        vec![
            String::from("https://fixture.rustic.test:8443/assets/theme.css"),
            String::from("https://fixture.rustic.test:8443/assets/extra.css"),
        ]
    );

    // Before external CSS: `.banner` has no custom background.
    let card_id = page.dom().get_element_by_id("card").unwrap();
    assert!(
        page.layout()
            .box_for_node(card_id)
            .unwrap()
            .bg_color
            .is_none()
    );

    // Apply external stylesheet: `.banner` receives background & `h1` gets crimson color at 2x scale.
    page.add_stylesheet(
        ".banner { background-color: #dbeafe; padding: 12px; } h1 { color: #b91c1c; }",
    );
    let card_box = page.layout().box_for_node(card_id).unwrap();
    assert_eq!(card_box.bg_color, Some(Rgba::rgb(0xDB, 0xEA, 0xFE)));

    let scaled_h1 = page.layout().display_list.iter().find(|cmd| {
        matches!(
            cmd,
            DrawCmd::DrawTextScaled { scale: 2, color, text, .. }
                if *color == Rgba::rgb(0xB9, 0x1C, 0x1C) && text.contains("RusticOS Web v6")
        )
    });
    assert!(
        scaled_h1.is_some(),
        "expected 2x scaled <h1> with external CSS color in display list"
    );
}
