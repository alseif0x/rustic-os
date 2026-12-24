// SPDX-License-Identifier: Apache-2.0
//! Tier-1 host contract tests for `rustic-web` covering W1 (HTML/CSS + images),
//! W2 (UTF-8 Unicode preservation), W3 (sandboxed JS DOM mutation), W4 (labeled
//! forms GET/POST), URL handling, and hostile-input safety limits.

use rustic_web::{
    ClickOutcome, Dom, DrawCmd, Edges, HttpMethod, JsError, JsRuntime, MAX_HTML_DEPTH, Rgba,
    WebError, WebPage, decode_image, parse_html, parse_url, percent_encode_form, resolve_url,
};

fn build_bmp_24(width: u32, height: u32, top_down: bool, rows_rgb: &[&[(u8, u8, u8)]]) -> Vec<u8> {
    let raw_row = (width as usize) * 3;
    let row_stride = (raw_row + 3) & !3;
    let pixel_bytes = row_stride * (height as usize);
    let file_size = 54 + pixel_bytes;

    let mut buf = Vec::with_capacity(file_size);
    // 14-byte BITMAPFILEHEADER
    buf.extend_from_slice(b"BM");
    buf.extend_from_slice(&(file_size as u32).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&54u32.to_le_bytes());
    // 40-byte BITMAPINFOHEADER
    buf.extend_from_slice(&40u32.to_le_bytes());
    buf.extend_from_slice(&(width as i32).to_le_bytes());
    let h_field = if top_down {
        -(height as i32)
    } else {
        height as i32
    };
    buf.extend_from_slice(&h_field.to_le_bytes());
    buf.extend_from_slice(&1u16.to_le_bytes()); // planes
    buf.extend_from_slice(&24u16.to_le_bytes()); // bpp
    buf.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    buf.extend_from_slice(&(pixel_bytes as u32).to_le_bytes());
    buf.extend_from_slice(&2835u32.to_le_bytes());
    buf.extend_from_slice(&2835u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    for out_row in 0..height as usize {
        let src_row = if top_down {
            out_row
        } else {
            height as usize - 1 - out_row
        };
        for &(r, g, b) in rows_rgb[src_row] {
            buf.push(b);
            buf.push(g);
            buf.push(r);
        }
        buf.resize(buf.len() + (row_stride - raw_row), 0);
    }
    buf
}

fn build_bmp_32_top_down(width: u32, height: u32, pixels_rgba: &[(u8, u8, u8, u8)]) -> Vec<u8> {
    let pixel_bytes = (width as usize) * (height as usize) * 4;
    let file_size = 54 + pixel_bytes;

    let mut buf = Vec::with_capacity(file_size);
    buf.extend_from_slice(b"BM");
    buf.extend_from_slice(&(file_size as u32).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&54u32.to_le_bytes());
    buf.extend_from_slice(&40u32.to_le_bytes());
    buf.extend_from_slice(&(width as i32).to_le_bytes());
    buf.extend_from_slice(&(-(height as i32)).to_le_bytes());
    buf.extend_from_slice(&1u16.to_le_bytes());
    buf.extend_from_slice(&32u16.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&(pixel_bytes as u32).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    for &(r, g, b, a) in pixels_rgba {
        buf.push(b);
        buf.push(g);
        buf.push(r);
        buf.push(a);
    }
    buf
}

#[test]
fn w1_html_css_layout_and_local_images() {
    let html = r#"<!DOCTYPE html>
<html>
<head>
  <title>RusticOS W1 Fixture</title>
  <style>
    /* Verify element, class, ID specificity and shorthand properties */
    body { background-color: #fafafa; color: #101010; padding: 8px; }
    h1 { color: navy; margin: 10px 0; }
    .card { width: 240px; height: 90px; margin: 12px 16px; padding: 8px; background-color: #204060; color: white; border: 1px solid #00ff00; }
    div.card { background-color: #336699; }
    #hero { border-color: rgb(255, 128, 0); }
    p, li { color: #222222; }
  </style>
</head>
<body>
  <!-- Header section -->
  <h1>RusticOS Stage 1</h1>
  <p>Read the <a id="docs-link" href="/docs/guide.html">Guide</a> now.</p>
  <ul id="features">
    <li>Isolated tabs</li>
    <li>Local rendering</li>
  </ul>
  <img id="ppm-img" src="assets/logo.ppm" alt="PPM Logo">
  <img id="bmp-img" src="/img/badge.bmp" alt="BMP Badge">
  <div id="hero" class="card" style="margin-left: 20px;">Styled box content</div>
</body>
</html>"#;

    let mut page = WebPage::load("https://fixture.local:8443/w1/index.html", html, 800, 600);
    assert_eq!(page.title(), "RusticOS W1 Fixture");
    assert!(page.js_errors().is_empty());

    // Required image sources resolved cleanly relative to base URL.
    assert_eq!(
        page.image_sources(),
        vec![
            "https://fixture.local:8443/w1/assets/logo.ppm".to_string(),
            "https://fixture.local:8443/img/badge.bmp".to_string(),
        ]
    );

    // Attach P6 PPM (2x2) with header comment and 24-bit bottom-up BMP (3x2, padded rows).
    let mut ppm_p6 = b"P6\n# rustic logo\n2 2\n255\n".to_vec();
    ppm_p6.extend_from_slice(&[
        255, 0, 0, // red
        0, 255, 0, // green
        0, 0, 255, // blue
        255, 255, 0, // yellow
    ]);
    page.attach_image("https://fixture.local:8443/w1/assets/logo.ppm", &ppm_p6)
        .expect("valid P6 PPM must decode");

    let bmp_24 = build_bmp_24(
        3,
        2,
        false,
        &[
            &[(10, 20, 30), (40, 50, 60), (70, 80, 90)],
            &[(100, 110, 120), (130, 140, 150), (160, 170, 180)],
        ],
    );
    page.attach_image("/img/badge.bmp", &bmp_24)
        .expect("valid 24-bit BMP must decode");

    let ppm_dec = page
        .image("assets/logo.ppm")
        .expect("PPM image must be retrievable by relative src");
    assert_eq!((ppm_dec.width, ppm_dec.height), (2, 2));
    assert_eq!(
        ppm_dec.pixels_argb,
        vec![0xFFFF_0000, 0xFF00_FF00, 0xFF00_00FF, 0xFFFF_FF00]
    );

    let bmp_dec = page
        .image("https://fixture.local:8443/img/badge.bmp")
        .expect("BMP image must be retrievable by resolved URL");
    assert_eq!((bmp_dec.width, bmp_dec.height), (3, 2));
    assert_eq!(bmp_dec.pixels_argb[0], 0xFF0A_141E);
    assert_eq!(bmp_dec.pixels_argb[5], 0xFFA0_AAB4);

    // Also validate P3 ASCII PPM and 32-bit top-down BMP directly.
    let ppm_p3 = b"P3\n# ascii\n2 1\n255\n12 34 56  78 90 123\n";
    let p3_dec = decode_image(ppm_p3).expect("P3 PPM must decode");
    assert_eq!(p3_dec.pixels_argb, vec![0xFF0C_2238, 0xFF4E_5A7B]);

    let bmp_32 = build_bmp_32_top_down(2, 1, &[(1, 2, 3, 255), (4, 5, 6, 128)]);
    let b32_dec = decode_image(&bmp_32).expect("32-bit BMP must decode");
    assert_eq!(b32_dec.pixels_argb, vec![0xFF01_0203, 0x8004_0506]);

    // Check DOM structure.
    let h1_ids = page.dom().find_by_tag("h1");
    assert_eq!(h1_ids.len(), 1);
    assert_eq!(page.dom().text_content(h1_ids[0]), "RusticOS Stage 1");
    assert_eq!(page.dom().find_by_tag("li").len(), 2);

    // Check exact CSS cascade and LayoutBox geometry for #hero.
    let hero_id = page
        .dom()
        .get_element_by_id("hero")
        .expect("#hero must exist");
    let hero_box = page
        .layout()
        .box_for_node(hero_id)
        .expect("#hero must have a layout box");
    assert_eq!(hero_box.w, 240);
    assert_eq!(hero_box.h, 90);
    assert_eq!(
        hero_box.margin,
        Edges {
            top: 12,
            right: 16,
            bottom: 12,
            left: 20,
        }
    );
    assert_eq!(hero_box.padding, Edges::all(8));
    assert_eq!(hero_box.bg_color, Some(Rgba::rgb(0x33, 0x66, 0x99)));
    assert_eq!(hero_box.fg_color, Rgba::rgb(255, 255, 255));
    assert_eq!(hero_box.border_color, Some(Rgba::rgb(255, 128, 0)));
    assert_eq!(hero_box.x, 8 + 20); // body padding (8) + #hero margin-left (20)

    // Verify DrawImage commands use decoded dimensions in DisplayList.
    let draw_images: Vec<(&str, u32, u32)> = page
        .layout()
        .display_list
        .iter()
        .filter_map(|cmd| match cmd {
            DrawCmd::DrawImage { w, h, src, .. } => Some((src.as_str(), *w, *h)),
            _ => None,
        })
        .collect();
    assert_eq!(
        draw_images,
        vec![("assets/logo.ppm", 2, 2), ("/img/badge.bmp", 3, 2)]
    );

    // Clicking the link returns Navigate with resolved absolute URL.
    let link_id = page
        .dom()
        .get_element_by_id("docs-link")
        .expect("link must exist");
    let nav = page.click(link_id).expect("click on link must succeed");
    assert_eq!(
        nav,
        ClickOutcome::Navigate("https://fixture.local:8443/docs/guide.html".to_string())
    );
}

#[test]
fn w2_unicode_spanish_greek_cjk_and_entities() {
    let spanish = "¡Hola España! áéíóúüñ ÁÉÍÓÚÜÑ ¿Qué tal?";
    let greek = "Ελληνικά Αβγδ Ωμέγα αβγδεζηθικλμνξοπρστυφχψω";
    let cjk = "日本語 中文 漢字 世界";

    let html = format!(
        r#"<!DOCTYPE html>
<html>
<head>
  <title>Hidden Title</title>
  <style>p {{ color: black; }}</style>
  <script>/* hidden script */ let x = 1;</script>
</head>
<body>
  <p id="es">{spanish}</p>
  <p id="el">{greek}</p>
  <p id="cjk">{cjk}</p>
  <p id="ent">A &amp; B &lt;C&gt; &quot;D&quot; &apos;E&apos; &#241; &#x03A9; &#x65E5;&nbsp;OK</p>
</body>
</html>"#
    );

    let page = WebPage::load("https://fixture.local/w2", &html, 800, 600);
    let visible = page.extract_text();

    assert!(
        !visible.contains('\u{FFFD}'),
        "zero replacement characters permitted"
    );
    assert!(!visible.contains("Hidden Title"));
    assert!(!visible.contains("hidden script"));
    assert!(visible.contains(spanish));
    assert!(visible.contains(greek));
    assert!(visible.contains(cjk));

    let ent_id = page.dom().get_element_by_id("ent").expect("#ent exists");
    let ent_text = page.dom().text_content(ent_id);
    assert_eq!(ent_text, "A & B <C> \"D\" 'E' ñ Ω 日\u{00A0}OK");
    assert!(!ent_text.contains('\u{FFFD}'));

    // Verify DrawText commands carry exact UTF-8 without corruption.
    let drawn: String = page
        .layout()
        .display_list
        .iter()
        .filter_map(|cmd| match cmd {
            DrawCmd::DrawText { text, .. } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(" ");
    assert!(!drawn.contains('\u{FFFD}'));
    assert!(drawn.contains("¡Hola España!"));
    assert!(drawn.contains("Ελληνικά"));
    assert!(drawn.contains("日本語"));
}

#[test]
fn w3_javascript_event_listener_counter() {
    let html = r#"<!DOCTYPE html>
<html>
<body>
  <p>Counter: <span id="count">0</span></p>
  <button id="inc">Increment</button>
  <script>
    function attachCounter() {
      let n = 0;
      const btn = document.getElementById("inc");
      const out = document.getElementById("count");
      btn.addEventListener("click", () => {
        n += 1;
        out.textContent = String(n);
        out.setAttribute("data-count", "" + n);
      });
    }
    attachCounter();
  </script>
</body>
</html>"#;

    let mut page = WebPage::load("https://fixture.local/w3-listener", html, 640, 480);
    assert!(
        page.js_errors().is_empty(),
        "errors: {:?}",
        page.js_errors()
    );

    let btn_id = page.dom().get_element_by_id("inc").expect("#inc exists");
    let count_id = page
        .dom()
        .get_element_by_id("count")
        .expect("#count exists");

    let sem_count = |p: &WebPage| -> String {
        p.semantic_nodes()
            .iter()
            .find(|n| n.node_id == count_id)
            .expect("semantic node for #count")
            .text
            .clone()
    };

    assert_eq!(page.dom().text_content(count_id), "0");
    assert_eq!(sem_count(&page), "0");

    // First click (e.g., human interaction)
    assert_eq!(page.click(btn_id).unwrap(), ClickOutcome::DomUpdated);
    assert_eq!(page.dom().text_content(count_id), "1");
    assert_eq!(page.dom().attr(count_id, "data-count"), Some("1"));
    assert_eq!(sem_count(&page), "1");

    // Second click (e.g., semantic API interaction via same button ID)
    let api_btn_id = page
        .semantic_nodes()
        .iter()
        .find(|n| n.role == "button" && n.name == "Increment")
        .expect("semantic button")
        .node_id;
    assert_eq!(api_btn_id, btn_id);
    assert_eq!(page.click(api_btn_id).unwrap(), ClickOutcome::DomUpdated);
    assert_eq!(page.dom().text_content(count_id), "2");
    assert_eq!(page.dom().attr(count_id, "data-count"), Some("2"));
    assert_eq!(sem_count(&page), "2");
}

#[test]
fn w3_javascript_inline_onclick_counter() {
    let html = r#"<!DOCTYPE html>
<html>
<body>
  <span id="count">0</span>
  <button id="btn" onclick="stepCounter()">Add</button>
  <script>
    function stepCounter() {
      const el = document.getElementById("count");
      let cur = parseInt(el.textContent);
      cur++;
      el.innerText = "" + cur;
    }
  </script>
</body>
</html>"#;

    let mut page = WebPage::load("https://fixture.local/w3-onclick", html, 640, 480);
    assert!(page.js_errors().is_empty());

    let btn_id = page.dom().get_element_by_id("btn").unwrap();
    let count_id = page.dom().get_element_by_id("count").unwrap();

    assert_eq!(page.dom().text_content(count_id), "0");
    assert_eq!(page.click(btn_id).unwrap(), ClickOutcome::DomUpdated);
    assert_eq!(page.dom().text_content(count_id), "1");
    assert_eq!(page.click(btn_id).unwrap(), ClickOutcome::DomUpdated);
    assert_eq!(page.dom().text_content(count_id), "2");

    let sem = page
        .semantic_nodes()
        .iter()
        .find(|n| n.node_id == count_id)
        .expect("#count semantic node");
    assert_eq!(sem.text, "2");
}

#[test]
fn w3_javascript_control_flow_and_dom_helpers() {
    let html = r#"<!DOCTYPE html>
<html>
<body>
  <div id="out" data-seed="10">0</div>
  <script>
    let a = 1, b = 2;
    let sum = a + b;
    for (let i = 1; i <= 4; i++) {
      if (i === 2) {
        sum += 10;
      } else if (i > 3) {
        sum += i;
      } else {
        sum += 1;
      }
    }
    const out = document.getElementById("out");
    const seed = Number(out.getAttribute("data-seed"));
    out.textContent = "total=" + String(sum + seed);
  </script>
</body>
</html>"#;

    let page = WebPage::load("https://fixture.local/w3-flow", html, 640, 480);
    assert!(
        page.js_errors().is_empty(),
        "errors: {:?}",
        page.js_errors()
    );
    let out_id = page.dom().get_element_by_id("out").unwrap();
    // a+b=3; i=1:+1(4), i=2:+10(14), i=3:+1(15), i=4:+4(19); +seed(10) = 29
    assert_eq!(page.dom().text_content(out_id), "total=29");
}

#[test]
fn w4_labeled_forms_focus_and_get_post_submission() {
    let html = r#"<!DOCTYPE html>
<html>
<body>
  <form id="get-form" method="GET" action="/search?lang=es">
    <label for="q">Search Query</label>
    <input id="q" name="q" type="text" value="">
    <label>City <input id="city" name="city" type="text" value="Madrid"></label>
    <button id="go-get" type="submit">Find</button>
  </form>

  <form id="post-form" method="POST" action="submit.cgi">
    <label for="user">User Name</label>
    <input id="user" name="user" type="text" value="">
    <label for="note">Notes</label>
    <textarea id="note" name="note">initial</textarea>
    <input id="go-post" type="submit" value="Send">
  </form>
</body>
</html>"#;

    let mut page = WebPage::load(
        "https://fixture.local:8443/forms/index.html",
        html,
        800,
        600,
    );

    let q_id = page.dom().get_element_by_id("q").unwrap();
    let city_id = page.dom().get_element_by_id("city").unwrap();
    let go_get_id = page.dom().get_element_by_id("go-get").unwrap();
    let user_id = page.dom().get_element_by_id("user").unwrap();
    let note_id = page.dom().get_element_by_id("note").unwrap();
    let go_post_id = page.dom().get_element_by_id("go-post").unwrap();

    // Verify accessible label resolution for both `<label for=...>` and wrapping `<label>`.
    let find_sem = |p: &WebPage, id: usize| {
        p.semantic_nodes()
            .iter()
            .find(|n| n.node_id == id)
            .cloned()
            .expect("semantic node must exist")
    };
    assert_eq!(find_sem(&page, q_id).name, "Search Query");
    assert_eq!(find_sem(&page, q_id).role, "textbox");
    assert_eq!(find_sem(&page, city_id).name, "City");
    assert_eq!(find_sem(&page, user_id).name, "User Name");
    assert_eq!(find_sem(&page, note_id).name, "Notes");

    // Keyboard focus traversal cycles cleanly through all controls.
    assert_eq!(page.focused_node(), None);
    assert_eq!(page.focus_next(), Some(q_id));
    assert!(find_sem(&page, q_id).focused);
    assert_eq!(page.focus_next(), Some(city_id));
    assert_eq!(page.focus_next(), Some(go_get_id));
    assert_eq!(page.focus_next(), Some(user_id));
    assert_eq!(page.focus_next(), Some(note_id));
    assert_eq!(page.focus_next(), Some(go_post_id));
    assert_eq!(page.focus_next(), Some(q_id)); // wraps around

    // Populate GET form with spaces and UTF-8 Spanish text, then click submit.
    page.set_value(q_id, "hola España & más").unwrap();
    assert_eq!(find_sem(&page, q_id).value, "hola España & más");
    let get_outcome = page.click(go_get_id).expect("GET submit must succeed");
    let ClickOutcome::Submit(get_sub) = get_outcome else {
        panic!("expected ClickOutcome::Submit for GET form");
    };
    assert_eq!(get_sub.method, HttpMethod::Get);
    assert_eq!(get_sub.content_type, None);
    assert!(get_sub.body.is_empty());
    assert_eq!(
        get_sub.url,
        "https://fixture.local:8443/search?lang=es&q=hola+Espa%C3%B1a+%26+m%C3%A1s&city=Madrid"
    );

    // Populate POST form and submit via both click and submit_form().
    assert!(page.focus_node(user_id));
    page.set_value(user_id, "Ada Lovelace").unwrap();
    page.set_value(note_id, "日本語 100%").unwrap();

    let post_outcome = page.click(go_post_id).expect("POST submit must succeed");
    let ClickOutcome::Submit(post_sub) = post_outcome else {
        panic!("expected ClickOutcome::Submit for POST form");
    };
    assert_eq!(post_sub.method, HttpMethod::Post);
    assert_eq!(post_sub.url, "https://fixture.local:8443/forms/submit.cgi");
    assert_eq!(
        post_sub.content_type.as_deref(),
        Some("application/x-www-form-urlencoded")
    );
    assert_eq!(
        String::from_utf8(post_sub.body.clone()).unwrap(),
        "user=Ada+Lovelace&note=%E6%97%A5%E6%9C%AC%E8%AA%9E+100%25"
    );

    // Submitting directly from a field inside the form produces the exact same payload.
    assert_eq!(page.submit_form(user_id).unwrap(), post_sub);

    // Setting value on a non-editable element fails cleanly.
    assert_eq!(
        page.set_value(go_get_id, "nope"),
        Err(WebError::NotEditable)
    );
}

#[test]
fn safety_js_budget_malformed_images_and_deep_html() {
    // 1. Infinite loop hits hard JS step budget cleanly without hanging.
    let mut dom = Dom::new();
    let mut rt = JsRuntime::new();
    assert_eq!(
        rt.exec_script(&mut dom, "while (true) {}"),
        Err(JsError::BudgetExceeded)
    );

    // Infinite recursion hits call-depth budget cleanly.
    assert_eq!(
        rt.exec_script(&mut dom, "function loop() { return loop(); } loop();"),
        Err(JsError::BudgetExceeded)
    );

    // Page load records JS budget error safely without panicking.
    let page = WebPage::load(
        "https://fixture.local/hang",
        "<p>Safe</p><script>while (true) {}</script>",
        640,
        480,
    );
    assert_eq!(page.js_errors().len(), 1);
    assert!(page.extract_text().contains("Safe"));

    // 2. Truncated, oversized, or invalid BMP/PPM images are rejected safely.
    assert!(matches!(
        decode_image(b"BM\x00\x00\x00"),
        Err(WebError::InvalidImage(_))
    ));
    assert!(matches!(
        decode_image(b"P6\n4 4\n255\n\x01\x02\x03"),
        Err(WebError::InvalidImage(_))
    ));
    assert!(matches!(
        decode_image(b"P3\n2 2\n255\n10 20 30"),
        Err(WebError::InvalidImage(_))
    ));
    assert_eq!(
        decode_image(b"P6\n1921 1\n255\n"),
        Err(WebError::ImageTooLarge)
    );
    assert!(matches!(
        decode_image(b"PNG\x89not-supported"),
        Err(WebError::InvalidImage(_))
    ));

    // 3. Deeply nested HTML beyond MAX_HTML_DEPTH never stack-overflows.
    let deep_count = MAX_HTML_DEPTH + 64;
    let mut deep_html = String::new();
    for _ in 0..deep_count {
        deep_html.push_str("<div>");
    }
    deep_html.push_str("leaf");
    for _ in 0..deep_count {
        deep_html.push_str("</div>");
    }
    let deep_dom = parse_html(&deep_html);
    assert!(deep_dom.extract_visible_text().contains("leaf"));

    // 4. URL parser & resolver validation.
    let parsed = parse_url("HTTPS://Example.Local:8443/a/b?k=1#frag").unwrap();
    assert_eq!(parsed.scheme, "https");
    assert_eq!(parsed.host, "example.local");
    assert_eq!(parsed.port, 8443);
    assert_eq!(parsed.path_and_query, "/a/b?k=1");

    let default_http = parse_url("http://example.local").unwrap();
    assert_eq!(default_http.port, 80);
    assert_eq!(default_http.path_and_query, "/");

    assert!(parse_url("ftp://example.local").is_err());
    assert!(parse_url("https://:443/").is_err());
    assert!(parse_url("https://bad host/").is_err());

    assert_eq!(
        resolve_url("https://a.test/dir/page.html?x=1", "../img/a.ppm"),
        "https://a.test/img/a.ppm"
    );
    assert_eq!(
        resolve_url("https://a.test/dir/page.html?x=1", "?y=2"),
        "https://a.test/dir/page.html?y=2"
    );
    assert_eq!(percent_encode_form("a b+c&ñ"), "a+b%2Bc%26%C3%B1");
}
