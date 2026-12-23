// SPDX-License-Identifier: Apache-2.0
//! Host integration tests for M22.1 Browser v3: CSS Grid, CSS custom properties
//! (`--var` / `var(...)`), `border-radius`, `localStorage`, and `classList`.

use rustic_web::{Rgba, WebPage};

#[test]
fn css_grid_custom_properties_and_border_radius_layout_cleanly() {
    let html = r#"<!doctype html>
<html>
<head>
<style>
  :root { --accent: #38bdf8; --card-bg: #1e293b; }
  .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  .card { background: var(--card-bg); color: var(--accent); border-radius: 8px; padding: 4px; }
</style>
</head>
<body>
  <div id="g" class="grid">
    <div id="c1" class="card">Left</div>
    <div id="c2" class="card">Right</div>
    <div id="c3" class="card">Row2</div>
  </div>
</body>
</html>"#;

    let page = WebPage::load("https://v3.rustic.test/", html, 420, 300);
    let b1 = page
        .layout()
        .box_for_node(page.dom().get_element_by_id("c1").unwrap())
        .unwrap();
    let b2 = page
        .layout()
        .box_for_node(page.dom().get_element_by_id("c2").unwrap())
        .unwrap();
    let b3 = page
        .layout()
        .box_for_node(page.dom().get_element_by_id("c3").unwrap())
        .unwrap();

    // Two columns on row 1, third card wraps to row 2.
    assert_eq!(b1.y, b2.y);
    assert!(b2.x > b1.x + b1.w as i32);
    assert!(b3.y > b1.y);
    assert_eq!(b3.x, b1.x);

    // Custom properties `--accent` and `--card-bg` resolved into computed colors.
    assert_eq!(b1.fg_color, Rgba::rgb(0x38, 0xbd, 0xf8));
    assert_eq!(b1.bg_color, Some(Rgba::rgb(0x1e, 0x29, 0x3b)));
}

#[test]
fn js_local_storage_and_class_list_mutate_dom() {
    let html = r#"<!doctype html>
<html><body>
  <div id="box" class="base">init</div>
  <script>
    localStorage.setItem("theme", "dark");
    var el = document.getElementById("box");
    el.classList.add("active");
    var hasActive = el.classList.contains("active");
    el.classList.toggle("base");
    var hasBase = el.classList.contains("base");
    el.textContent = localStorage.getItem("theme") + ":" + hasActive + ":" + hasBase + ":" + el.className;
  </script>
</body></html>"#;

    let page = WebPage::load("https://v3.rustic.test/", html, 400, 200);
    let box_id = page.dom().get_element_by_id("box").unwrap();
    assert_eq!(page.dom().text_content(box_id), "dark:true:false:active");
}
