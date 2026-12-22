// SPDX-License-Identifier: Apache-2.0
//! Tier-1 host tests for M17 Browser v2: CSS Flexbox, inline SVG rasterization,
//! and upgraded sandboxed JS (`JSON`, `Array`, `querySelector`, `createElement`, `fetch`).

use rustic_web::{DrawCmd, JsFetchHandler, WebPage};

struct MockFetcher;

impl JsFetchHandler for MockFetcher {
    fn fetch(&mut self, url: &str) -> Result<(u16, String), String> {
        if url.ends_with("/api/items") {
            Ok((
                200,
                String::from(r#"{"title":"RusticOS","nums":[1,2,3,4,5]}"#),
            ))
        } else {
            Err(String::from("not_found"))
        }
    }
}

#[test]
fn flexbox_row_and_column_layout_positions_items_deterministically() {
    let html = r#"<html><head><style>
        .row { display: flex; flex-direction: row; justify-content: space-between; gap: 10px; width: 300px; }
        .card { width: 80px; height: 40px; background: #112233; }
        .col { display: flex; flex-direction: column; align-items: center; gap: 6px; width: 200px; }
        .pill { width: 60px; height: 20px; }
    </style></head><body>
        <div class="row">
            <div id="a" class="card">A</div>
            <div id="b" class="card">B</div>
            <div id="c" class="card">C</div>
        </div>
        <div class="col">
            <div id="p1" class="pill">1</div>
            <div id="p2" class="pill">2</div>
        </div>
    </body></html>"#;

    let page = WebPage::load("https://example.test/flex", html, 400, 300);
    let a = page
        .layout()
        .box_for_node(page.dom().get_element_by_id("a").unwrap())
        .unwrap();
    let b = page
        .layout()
        .box_for_node(page.dom().get_element_by_id("b").unwrap())
        .unwrap();
    let c = page
        .layout()
        .box_for_node(page.dom().get_element_by_id("c").unwrap())
        .unwrap();

    // All three row cards sit on the same y and progress left-to-right across 300px.
    assert_eq!(a.y, b.y);
    assert_eq!(b.y, c.y);
    assert!(b.x > a.x + 80);
    assert!(c.x > b.x + 80);

    // Column pills stack vertically with gap >= 6px and are centered horizontally.
    let p1 = page
        .layout()
        .box_for_node(page.dom().get_element_by_id("p1").unwrap())
        .unwrap();
    let p2 = page
        .layout()
        .box_for_node(page.dom().get_element_by_id("p2").unwrap())
        .unwrap();
    assert_eq!(p1.x, p2.x);
    assert!(p1.x > 60);
    assert_eq!(p2.y, p1.y + 20 + 6);
}

#[test]
fn inline_svg_rasterizes_into_display_list_and_semantic_tree() {
    let html = r##"<html><body>
        <svg id="logo" aria-label="Rustic Emblem" width="32" height="32" viewBox="0 0 16 16">
            <rect x="0" y="0" width="16" height="16" fill="#0f172a" />
            <circle cx="8" cy="8" r="4" fill="#38bdf8" />
        </svg>
    </body></html>"##;

    let page = WebPage::load("https://example.test/svg", html, 320, 200);
    let img_cmd = page.layout().display_list.iter().find_map(|c| match c {
        DrawCmd::DrawImage { w, h, src, .. } => Some((*w, *h, src.clone())),
        _ => None,
    });
    let (w, h, src) = img_cmd.expect("inline svg emitted DrawImage");
    assert_eq!((w, h), (32, 32));
    assert!(src.starts_with("svg://node/"));
    let decoded = page.image(&src).expect("rasterized svg cached");
    assert_eq!(decoded.pixels_argb[16 * 32 + 16], 0xFF38_BDF8);

    let sem = page
        .semantic_nodes()
        .iter()
        .find(|n| n.role == "image" && n.name == "Rustic Emblem");
    assert!(sem.is_some());
}

#[test]
fn js_supports_json_array_query_selector_create_element_and_fetch() {
    let html = r##"<html><body>
        <div id="host" class="box"></div>
        <p id="summary"></p>
        <button id="go">Load</button>
        <script>
            let btn = document.querySelector("#go");
            btn.addEventListener("click", function() {
                fetch("/api/items").then(r => r.json()).then(data => {
                    let evens = data.nums.filter(x => x % 2 === 0).map(x => x * 10);
                    evens.push(99);
                    let host = document.querySelector(".box");
                    let item = document.createElement("p");
                    item.id = "dynamic";
                    item.textContent = data.title + ":" + evens.join("-");
                    host.appendChild(item);
                    let meta = JSON.stringify({ count: evens.length, ok: true });
                    document.querySelector("#summary").textContent = meta;
                });
            });
        </script>
    </body></html>"##;

    let mut fetcher = MockFetcher;
    let mut page = WebPage::load_with_fetcher(
        "https://example.test/app",
        html,
        400,
        240,
        Some(&mut fetcher),
    );
    assert!(page.js_errors().is_empty(), "{:?}", page.js_errors());

    let btn_id = page.dom().get_element_by_id("go").unwrap();
    page.click_with_fetcher(btn_id, Some(&mut fetcher))
        .expect("click succeeded");
    assert!(page.js_errors().is_empty(), "{:?}", page.js_errors());

    let dyn_id = page
        .dom()
        .get_element_by_id("dynamic")
        .expect("dynamic element appended");
    assert_eq!(page.dom().text_content(dyn_id), "RusticOS:20-40-99");

    let summary_id = page.dom().get_element_by_id("summary").unwrap();
    assert_eq!(
        page.dom().text_content(summary_id),
        r#"{"count":3,"ok":true}"#
    );
}
