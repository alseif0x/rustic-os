// SPDX-License-Identifier: Apache-2.0
//! Tier-1 tests for M25 Browser v4 ES6+ JavaScript (`Promise`, `async`/`await`,
//! `Map`, `Set`, `Object.keys`/`values`/`entries`, template literals, `for..of`,
//! `try`/`catch`/`throw`) and Modern DOM APIs (`createElement`, `appendChild`,
//! `removeChild`, `setAttribute`, `getAttribute`, `dataset`).

#![forbid(unsafe_code)]

use rustic_web::{JsFetchHandler, WebPage};

struct StaticFetch;

impl JsFetchHandler for StaticFetch {
    fn fetch(&mut self, url: &str) -> Result<(u16, String), String> {
        if url.ends_with("/api/profile") {
            Ok((
                200,
                String::from(r#"{"user":"joe","roles":["admin","dev"]}"#),
            ))
        } else {
            Err(String::from("network_denied"))
        }
    }
}

#[test]
fn es6_promises_async_await_try_catch_and_templates_render_live_dom() {
    let html = r##"<html><head><title>M25 Browser v4</title></head><body>
        <div id="root" data-user-role="guest"></div>
        <button id="run">Run Async</button>
        <script>
            const root = document.getElementById("root");
            const seen = new Set(["aes", "gcm", "aes"]);
            seen.add("tls13");

            const meta = new Map([["cipher", "AES-128-GCM"]]);
            meta.set("version", 4);
            meta.set("drop", 99);
            meta.delete("drop");

            const stats = { ok: true, count: meta.size, tags: seen.size };
            const keys = Object.keys(stats).join(",");
            const pairs = [];
            for (const [k, v] of Object.entries(stats)) {
                pairs.push(`${k}=${v}`);
            }

            // Promise.resolve / reject / catch / all / new Promise
            let caught = "";
            Promise.reject("boom").then(x => x).catch(err => {
                caught = `recovered:${err}`;
                return caught;
            }).then(msg => {
                const p = document.createElement("p");
                p.id = "summary";
                p.setAttribute("data-badge", "m25");
                p.dataset.userRole = root.dataset.userRole + "->verified";
                p.textContent = `${msg}|${meta.get("cipher")}|v${meta.get("version")}|${Array.from(seen).join("+")}|${keys}|${pairs.join(";")}`;
                root.appendChild(p);
            });

            // async / await with fetch() and try/catch error handling
            async function loadProfile() {
                const res = await fetch("/api/profile");
                const data = await res.json();
                let failMsg = "";
                try {
                    await fetch("/api/denied");
                } catch (e) {
                    failMsg = `err:${e}`;
                }
                const card = document.createElement("p");
                card.id = "async_out";
                card.textContent = `hi ${data.user} (${data.roles.join("/")}) ${failMsg}`;
                root.appendChild(card);
                return data.user;
            }

            document.getElementById("run").addEventListener("click", async () => {
                const who = await loadProfile();
                const all = await Promise.all([
                    Promise.resolve(who),
                    new Promise((resolve) => resolve("done"))
                ]);
                root.setAttribute("data-last", `${all[0]}:${all[1]}`);
            });
        </script>
    </body></html>"##;

    let mut fetcher = StaticFetch;
    let mut page = WebPage::load_with_fetcher(
        "https://m25.rustic.test:8443/app",
        html,
        600,
        400,
        Some(&mut fetcher),
    );
    assert!(
        page.js_errors().is_empty(),
        "unexpected JS errors: {:?}",
        page.js_errors()
    );

    let summary_id = page
        .dom()
        .get_element_by_id("summary")
        .expect("summary node appended via Promise chain");
    assert_eq!(page.dom().attr(summary_id, "data-badge"), Some("m25"));
    assert_eq!(
        page.dom().attr(summary_id, "data-user-role"),
        Some("guest->verified")
    );
    let summary_text = page.dom().text_content(summary_id);
    assert_eq!(
        summary_text,
        "recovered:boom|AES-128-GCM|v4|aes+gcm+tls13|count,ok,tags|count=2;ok=true;tags=3"
    );

    // Click async button and verify awaited fetch() + try/catch + Promise.all + setAttribute
    let btn_id = page.dom().get_element_by_id("run").unwrap();
    page.click_with_fetcher(btn_id, Some(&mut fetcher)).unwrap();
    assert!(
        page.js_errors().is_empty(),
        "unexpected click JS errors: {:?}",
        page.js_errors()
    );
    let async_id = page
        .dom()
        .get_element_by_id("async_out")
        .expect("async_out element created by async/await");
    assert_eq!(
        page.dom().text_content(async_id),
        "hi joe (admin/dev) err:network_denied"
    );
    let root_id = page.dom().get_element_by_id("root").unwrap();
    assert_eq!(page.dom().attr(root_id, "data-last"), Some("joe:done"));

    // Verify rendered display list contains the dynamically created ES6+ text!
    let rendered = page.extract_text();
    assert!(rendered.contains("AES-128-GCM"), "rendered={rendered}");
    assert!(
        rendered.contains("hi joe (admin/dev)"),
        "rendered={rendered}"
    );
}

#[test]
fn try_catch_cannot_swallow_js_step_budget_exhaustion() {
    let html = r#"<html><body><script>
        try {
            while (true) {}
        } catch (e) {
            document.body.textContent = "escaped";
        }
    </script></body></html>"#;

    let page = WebPage::load("https://m25.rustic.test:8443/loop", html, 400, 300);
    assert!(
        page.js_errors()
            .iter()
            .any(|e| e.contains("budget exceeded")),
        "BudgetExceeded must never be caught by try/catch: {:?}",
        page.js_errors()
    );
    assert!(!page.extract_text().contains("escaped"));
}
