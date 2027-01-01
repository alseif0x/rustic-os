// SPDX-License-Identifier: Apache-2.0
//! Host unit tests for RusticBrowser isolated tabs.

use super::scene::*;
use super::*;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec;
use rustic_web::WebPage;

struct MockEvent {
    node_id: u64,
    action: String,
    arg: String,
}

struct MockTabBus {
    pages: BTreeMap<String, Value>,
    post_handler: BTreeMap<String, String>,
    tls_errors: BTreeMap<String, String>,
    vfs_allow: bool,
    events: VecDeque<MockEvent>,
    next_window_id: u64,
    opened_windows: Vec<String>,
    closed_windows: Vec<u64>,
    last_scene_nodes: Vec<Value>,
    last_scene_cmds: Vec<Value>,
    scene_pushes: usize,
    posted_bodies: Vec<(String, String)>,
    get_paths: Vec<String>,
    written_files: BTreeMap<String, Vec<u8>>,
    vfs_files: BTreeMap<String, Vec<u8>>,
    notifications: Vec<(String, String)>,
    session_home: Option<String>,
    js_responses: VecDeque<String>,
    js_submitted: Vec<String>,
    next_js_job_id: u64,
    shell_config: Option<Value>,
    ticks: u64,
    too_large_paths: Vec<String>,
    stream_chunks: VecDeque<(u64, bool, String, bool)>,
    stream_starts: Vec<(String, String, u64, String, Option<String>)>,
}

impl MockTabBus {
    fn new() -> Self {
        Self {
            pages: BTreeMap::new(),
            post_handler: BTreeMap::new(),
            tls_errors: BTreeMap::new(),
            vfs_allow: false,
            events: VecDeque::new(),
            next_window_id: 1,
            opened_windows: Vec::new(),
            closed_windows: Vec::new(),
            last_scene_nodes: Vec::new(),
            last_scene_cmds: Vec::new(),
            scene_pushes: 0,
            posted_bodies: Vec::new(),
            get_paths: Vec::new(),
            written_files: BTreeMap::new(),
            vfs_files: BTreeMap::new(),
            notifications: Vec::new(),
            session_home: Some(String::from("/home/joe")),
            js_responses: VecDeque::new(),
            js_submitted: Vec::new(),
            next_js_job_id: 1,
            shell_config: None,
            ticks: 100,
            too_large_paths: Vec::new(),
            stream_chunks: VecDeque::new(),
            stream_starts: Vec::new(),
        }
    }

    fn push_event(&mut self, node_id: u64, action: &str, arg: &str) {
        self.events.push_back(MockEvent {
            node_id,
            action: String::from(action),
            arg: String::from(arg),
        });
    }

    fn find_node(&self, role: &str, name: &str) -> Option<&Value> {
        self.last_scene_nodes.iter().find(|n| {
            n.get("role").and_then(Value::as_str) == Some(role)
                && n.get("name").and_then(Value::as_str) == Some(name)
        })
    }
}

impl TabBus for MockTabBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        match (req.service.as_str(), req.action.as_str()) {
            ("vfs", "read") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                if let Some(bytes) = self.vfs_files.get(path) {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: Some(1),
                        payload: Value::Map(vec![(
                            String::from("content"),
                            Value::Bytes(bytes.clone()),
                        )]),
                        audit_seq: 1,
                    })
                } else if self.vfs_allow {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: Some(1),
                        payload: Value::Map(vec![(
                            String::from("content"),
                            Value::Str(String::from("SECRET")),
                        )]),
                        audit_seq: 1,
                    })
                } else {
                    Ok(CallResponse {
                        status: Err(RBusError::Denied),
                        new_version: None,
                        payload: Value::Map(vec![(
                            String::from("error"),
                            Value::Str(String::from("no_matching_grant")),
                        )]),
                        audit_seq: 1,
                    })
                }
            }
            ("vfs", "mkdir") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(Vec::new()),
                audit_seq: 1,
            }),
            ("vfs", "write") => {
                let path = req
                    .arg("path")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if !path.starts_with("/home/") {
                    return Ok(CallResponse {
                        status: Err(RBusError::Denied),
                        new_version: None,
                        payload: Value::Map(vec![(
                            String::from("error"),
                            Value::Str(String::from("no_matching_grant")),
                        )]),
                        audit_seq: 1,
                    });
                }
                let data = match req.arg("content") {
                    Some(Value::Str(s)) => s.as_bytes().to_vec(),
                    Some(Value::Bytes(b)) => b.clone(),
                    _ => Vec::new(),
                };
                self.written_files.insert(path, data);
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: Some(1),
                    payload: Value::Map(Vec::new()),
                    audit_seq: 1,
                })
            }
            ("session", "status") => {
                let home = self
                    .session_home
                    .clone()
                    .unwrap_or_else(|| String::from("/home/rustic"));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("home"), Value::Str(home))]),
                    audit_seq: 1,
                })
            }
            ("ui", "shell_config") => {
                if let Some(cfg) = self.shell_config.clone() {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: cfg,
                        audit_seq: 1,
                    })
                } else {
                    Err(RBusError::NotFound)
                }
            }
            ("ui", "notify") => {
                let title = req
                    .arg("title")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let body = req
                    .arg("body")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                self.notifications.push((title, body));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(Vec::new()),
                    audit_seq: 1,
                })
            }
            ("net", "https_get") => {
                let host = req.arg("host").and_then(Value::as_str).unwrap_or("");
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("/");
                if let Some(err_reason) = self.tls_errors.get(host) {
                    return Ok(CallResponse {
                        status: Err(RBusError::Denied),
                        new_version: None,
                        payload: Value::Map(vec![(
                            String::from("error"),
                            Value::Str(err_reason.clone()),
                        )]),
                        audit_seq: 2,
                    });
                }
                self.get_paths.push(String::from(path));
                if self.too_large_paths.iter().any(|p| p == path) {
                    return Ok(CallResponse {
                        status: Err(RBusError::TooLarge),
                        new_version: None,
                        payload: Value::Map(vec![(
                            String::from("error"),
                            Value::Str(String::from("payload_too_large")),
                        )]),
                        audit_seq: 2,
                    });
                }
                if let Some(body) = self.pages.get(path).cloned() {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("status"), Value::U64(200)),
                            (String::from("body"), body),
                        ]),
                        audit_seq: 2,
                    })
                } else {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("status"), Value::U64(404)),
                            (String::from("body"), Value::Str(String::from("not found"))),
                        ]),
                        audit_seq: 2,
                    })
                }
            }
            ("net", "https_stream_start") => {
                self.stream_starts.push((
                    String::from(req.arg("method").and_then(Value::as_str).unwrap_or("")),
                    String::from(req.arg("host").and_then(Value::as_str).unwrap_or("")),
                    req.arg("port").and_then(Value::as_u64).unwrap_or(0),
                    String::from(req.arg("path").and_then(Value::as_str).unwrap_or("")),
                    req.arg("ip").and_then(Value::as_str).map(String::from),
                ));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("stream_id"), Value::U64(77)),
                        (String::from("status"), Value::U64(0)),
                        (String::from("headers_ready"), Value::Bool(false)),
                        (String::from("proto"), Value::Str(String::from("pending"))),
                    ]),
                    audit_seq: 2,
                })
            }
            ("net", "https_stream_poll") => {
                assert_eq!(req.arg("stream_id").and_then(Value::as_u64), Some(77));
                let (status, ready, chunk, done) =
                    self.stream_chunks
                        .pop_front()
                        .unwrap_or((200, true, String::new(), true));
                let n = chunk.len() as u64;
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("status"), Value::U64(status)),
                        (String::from("headers_ready"), Value::Bool(ready)),
                        (
                            String::from("proto"),
                            Value::Str(String::from(if ready { "h2" } else { "pending" })),
                        ),
                        (String::from("bytes"), Value::U64(n)),
                        (String::from("chunk"), Value::Str(chunk)),
                        (String::from("done"), Value::Bool(done)),
                    ]),
                    audit_seq: 2,
                })
            }
            ("net", "https_post") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("/");
                let body = req.arg("body").and_then(Value::as_str).unwrap_or("");
                self.posted_bodies
                    .push((String::from(path), String::from(body)));
                let html = self.post_handler.get(path).cloned().unwrap_or_else(|| {
                    format!("<html><body><p id=\"echo\">{body}</p></body></html>")
                });
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("status"), Value::U64(200)),
                        (String::from("body"), Value::Str(html)),
                    ]),
                    audit_seq: 3,
                })
            }
            ("ui", "open") => {
                let title = req
                    .arg("title")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let id = self.next_window_id;
                self.next_window_id += 1;
                self.opened_windows.push(title);
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("window_id"), Value::U64(id))]),
                    audit_seq: 4,
                })
            }
            ("ui", "set_scene") => {
                self.scene_pushes += 1;
                if let Some(Value::List(nodes)) = req.arg("nodes") {
                    self.last_scene_nodes = nodes.clone();
                }
                if let Some(Value::Bytes(bin)) = req.arg("scene_bin") {
                    self.last_scene_cmds = super::tests_v6::decode_scene_bin(bin);
                } else if let Some(Value::List(cmds)) = req.arg("cmds") {
                    self.last_scene_cmds = cmds.clone();
                }
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("ok"), Value::Bool(true)),
                        (String::from("replaced_chars"), Value::U64(0)),
                        (String::from("blits"), Value::U64(self.scene_pushes as u64)),
                    ]),
                    audit_seq: 5,
                })
            }
            ("ui", "poll_event") => {
                if let Some(ev) = self.events.pop_front() {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("has_event"), Value::Bool(true)),
                            (String::from("node_id"), Value::U64(ev.node_id)),
                            (String::from("action"), Value::Str(ev.action)),
                            (String::from("arg"), Value::Str(ev.arg)),
                        ]),
                        audit_seq: 6,
                    })
                } else {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("has_event"), Value::Bool(false)),
                            (String::from("node_id"), Value::U64(0)),
                            (String::from("action"), Value::Str(String::new())),
                            (String::from("arg"), Value::Str(String::new())),
                        ]),
                        audit_seq: 6,
                    })
                }
            }
            ("ui", "close") => {
                if let Some(id) = req.arg("window_id").and_then(Value::as_u64) {
                    self.closed_windows.push(id);
                }
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("closed"), Value::Bool(true))]),
                    audit_seq: 7,
                })
            }
            ("js", "submit_job") => {
                if self.js_responses.is_empty() {
                    return Ok(CallResponse {
                        status: Err(RBusError::Unsupported),
                        new_version: None,
                        payload: Value::Map(vec![(
                            String::from("error"),
                            Value::Str(String::from("quickjs_unavailable")),
                        )]),
                        audit_seq: 8,
                    });
                }
                if let Some(Value::Str(payload)) = req.arg("payload") {
                    self.js_submitted.push(payload.clone());
                }
                let id = self.next_js_job_id;
                self.next_js_job_id += 1;
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("job_id"), Value::U64(id))]),
                    audit_seq: 8,
                })
            }
            ("js", "poll_result") => {
                let result = self.js_responses.pop_front().unwrap_or_default();
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("ready"), Value::Bool(true)),
                        (String::from("result"), Value::Str(result)),
                    ]),
                    audit_seq: 9,
                })
            }
            _ => Err(RBusError::NotFound),
        }
    }

    fn clock_ticks(&self) -> u64 {
        self.ticks
    }

    fn sleep_briefly(&mut self) {
        self.ticks = self.ticks.saturating_add(10);
    }
}

#[test]
fn w1_renders_html_css_and_ppm_p3_image_with_vfs_isolation() {
    let mut bus = MockTabBus::new();
    bus.pages.insert(
        String::from("/w1"),
        Value::Str(String::from(
            "<html><head><title>W1 Page</title></head><body>\
             <h1>RusticOS W1</h1>\
             <p>Native browser box test</p>\
             <a href=\"/w2\">Next Page</a>\
             <ul><li>Item One</li><li>Item Two</li></ul>\
             <img src=\"/img/logo.ppm\" width=\"2\" height=\"2\">\
             <div id=\"card\" style=\"width:200px;height:40px;background-color:#2266aa;margin:8px;padding:4px;color:#ffffff\">Styled Box</div>\
             </body></html>",
        )),
    );
    bus.pages.insert(
        String::from("/img/logo.ppm"),
        Value::Str(String::from(
            "P3\n2 2\n255\n255 0 0  0 255 0\n0 0 255  255 255 0\n",
        )),
    );

    let cfg = TabConfig::parse(
        "url=https://fixture.rustic.test:8443/w1 ip=10.0.2.2 mode=once probe_vfs_denied=1",
    )
    .unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.window_id, 1);
    assert!(report.vfs_denied_ok);
    assert_eq!(report.images_loaded, 1);
    assert_eq!(report.replaced_chars, 0);
    assert_eq!(bus.opened_windows, vec!["W1 Page — RusticBrowser"]);

    let roles: Vec<&str> = bus
        .last_scene_nodes
        .iter()
        .filter_map(|n| n.get("role").and_then(Value::as_str))
        .collect();
    for expected in [
        "document",
        "heading",
        "paragraph",
        "link",
        "list",
        "list_item",
        "image",
        "container",
    ] {
        assert!(
            roles.contains(&expected),
            "missing role {expected} in {roles:?}"
        );
    }

    let img_cmd = bus
        .last_scene_cmds
        .iter()
        .find(|c| c.get("kind").and_then(Value::as_str) == Some("image"))
        .expect("expected DrawImage command in display list");
    assert_eq!(img_cmd.get("w").and_then(Value::as_u64), Some(2));
    assert_eq!(img_cmd.get("h").and_then(Value::as_u64), Some(2));
    let argb = img_cmd.get("argb").and_then(Value::as_bytes).unwrap();
    assert_eq!(argb.len(), 16);
    assert_eq!(
        u32::from_le_bytes([argb[0], argb[1], argb[2], argb[3]]),
        0xFFFF_0000
    );
}

#[test]
fn probe_vfs_denied_fails_immediately_if_vfs_is_allowed() {
    let mut bus = MockTabBus::new();
    bus.vfs_allow = true;
    let cfg =
        TabConfig::parse("url=https://fixture.rustic.test:8443/w1 probe_vfs_denied=1").unwrap();
    let err = execute(&cfg, &mut bus).unwrap_err();
    assert_eq!(err.stage, "probe_vfs");
    assert_eq!(err.reason, "vfs_unexpectedly_allowed");
    assert!(bus.opened_windows.is_empty());
}

#[test]
fn w2_preserves_trilingual_utf8_with_zero_replacement_glyphs() {
    let mut bus = MockTabBus::new();
    let html = "<html><head><title>W2 Unicode</title></head><body>\
        <p id=\"es\">¡Hola, España! áéíóúüñ ÁÉÍÓÚÜÑ ¿Cómo estás?</p>\
        <p id=\"gr\">Ελληνικά: Αβγδ Ωμέγα</p>\
        <p id=\"cjk\">日本語 中文 漢字 世界</p>\
        </body></html>";
    bus.pages
        .insert(String::from("/w2"), Value::Str(String::from(html)));

    let cfg = TabConfig::parse("url=https://fixture.rustic.test:8443/w2 mode=once").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.replaced_chars, 0);

    let texts: Vec<&str> = bus
        .last_scene_nodes
        .iter()
        .filter_map(|n| n.get("text").and_then(Value::as_str))
        .collect();
    let joined = texts.join("\n");
    assert!(joined.contains("¡Hola, España! áéíóúüñ ÁÉÍÓÚÜÑ ¿Cómo estás?"));
    assert!(joined.contains("Ελληνικά: Αβγδ Ωμέγα"));
    assert!(joined.contains("日本語 中文 漢字 世界"));
    assert!(!joined.contains('\u{FFFD}'));
}

#[test]
fn w3_local_user_click_and_api_click_both_increment_counter() {
    let html = "<html><body><h1>Counter</h1><span id=\"count\">0</span>\
        <button id=\"inc\">Increment</button>\
        <script>let n = 0; const btn = document.getElementById(\"inc\"); \
        btn.addEventListener(\"click\", () => { n = n + 1; \
        document.getElementById(\"count\").textContent = String(n); });</script>\
        </body></html>";

    // Discover the deterministic DOM node id for button#inc on this fixture.
    let probe_page = WebPage::load("https://fixture.rustic.test:8443/w3", html, 500, 300);
    let inc_id = probe_page.dom().get_element_by_id("inc").unwrap() as u64;

    let mut bus = MockTabBus::new();
    bus.pages
        .insert(String::from("/w3"), Value::Str(String::from(html)));
    // Queue an API click followed by a clean close event.
    bus.push_event(inc_id, "click", "");
    bus.push_event(0, "close", "");

    let cfg = TabConfig::parse(
        "url=https://fixture.rustic.test:8443/w3 mode=interactive user_click_id=inc",
    )
    .unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert!(report.user_click_ok);
    assert_eq!(report.events_handled, 2);
    assert_eq!(bus.closed_windows, vec![1]);
    // Immediate loading frame (0) + loaded initial push (1) + local user click (2) + API click (3).
    assert_eq!(bus.scene_pushes, 4);

    let count_node = bus.find_node("paragraph", "count").expect("count node");
    assert_eq!(count_node.get("text").and_then(Value::as_str), Some("2"));
}

#[test]
fn w4_post_and_get_forms_submit_values_and_render_responses() {
    let html = "<html><body>\
        <form method=\"POST\" action=\"/submit\">\
          <label for=\"user\">Username</label><input id=\"user\" name=\"user\" value=\"\">\
          <label for=\"note\">Note</label><input id=\"note\" name=\"note\" value=\"\">\
          <button id=\"send\" type=\"submit\">Send</button>\
        </form>\
        <form method=\"GET\" action=\"/search\">\
          <label for=\"q\">Query</label><input id=\"q\" name=\"q\" value=\"rustic\">\
          <button id=\"find\" type=\"submit\">Find</button>\
        </form>\
        </body></html>";
    let probe = WebPage::load("https://fixture.rustic.test:8443/w4", html, 500, 300);
    let user_id = probe.dom().get_element_by_id("user").unwrap() as u64;
    let note_id = probe.dom().get_element_by_id("note").unwrap() as u64;
    let send_id = probe.dom().get_element_by_id("send").unwrap() as u64;
    let find_id = probe.dom().get_element_by_id("find").unwrap() as u64;

    // 1. POST form submission with UTF-8 Spanish note.
    let mut bus = MockTabBus::new();
    bus.pages
        .insert(String::from("/w4"), Value::Str(String::from(html)));
    bus.post_handler.insert(
        String::from("/submit"),
        String::from(
            "<html><body><h1>Submitted</h1><p id=\"echo\">user=alice note=hola España</p></body></html>",
        ),
    );
    bus.push_event(user_id, "set_value", "alice");
    bus.push_event(note_id, "set_value", "hola España");
    bus.push_event(send_id, "click", "");
    bus.push_event(0, "close", "");

    let cfg = TabConfig::parse("url=https://fixture.rustic.test:8443/w4 mode=interactive").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.events_handled, 4);
    assert_eq!(bus.posted_bodies.len(), 1);
    assert_eq!(bus.posted_bodies[0].0, "/submit");
    assert_eq!(bus.posted_bodies[0].1, "user=alice&note=hola+Espa%C3%B1a");
    let echo = bus.find_node("paragraph", "echo").expect("echo node");
    assert_eq!(
        echo.get("text").and_then(Value::as_str),
        Some("user=alice note=hola España")
    );

    // 2. GET form submission encodes query string and displays response.
    let mut get_bus = MockTabBus::new();
    get_bus
        .pages
        .insert(String::from("/w4"), Value::Str(String::from(html)));
    get_bus.pages.insert(
        String::from("/search?q=rustic"),
        Value::Str(String::from(
            "<html><body><h1>Search</h1><p id=\"result\">query=rustic</p></body></html>",
        )),
    );
    get_bus.push_event(find_id, "click", "");
    get_bus.push_event(0, "close", "");

    let get_report = execute(&cfg, &mut get_bus).unwrap();
    assert_eq!(get_report.events_handled, 2);
    assert!(get_bus.get_paths.iter().any(|p| p == "/search?q=rustic"));
    let res = get_bus
        .find_node("paragraph", "result")
        .expect("result node");
    assert_eq!(
        res.get("text").and_then(Value::as_str),
        Some("query=rustic")
    );
}

#[test]
fn w5_tls_rejections_verify_exact_reason_and_open_no_window() {
    for (host, reason) in [
        ("expired.rustic.test", "cert_expired"),
        ("wrongname.rustic.test", "hostname_mismatch"),
        ("untrusted.rustic.test", "untrusted_ca"),
    ] {
        let mut bus = MockTabBus::new();
        bus.tls_errors
            .insert(String::from(host), String::from(reason));
        let args =
            format!("url=https://{host}:8444/w1 ip=10.0.2.2 mode=once expect_tls_err={reason}");
        let cfg = TabConfig::parse(&args).unwrap();
        let report = execute(&cfg, &mut bus).unwrap();
        assert_eq!(report.window_id, 0);
        assert_eq!(report.tls_rejected.as_deref(), Some(reason));
        assert!(bus.opened_windows.is_empty());
        assert!(
            report
                .format_line()
                .contains(&format!("tls_rejected={reason}"))
        );
    }

    // Unexpected success fails closed.
    let mut ok_bus = MockTabBus::new();
    ok_bus
        .pages
        .insert(String::from("/w1"), Value::Str(String::from("<p>ok</p>")));
    let cfg =
        TabConfig::parse("url=https://expired.rustic.test:8444/w1 expect_tls_err=cert_expired")
            .unwrap();
    let err = execute(&cfg, &mut ok_bus).unwrap_err();
    assert_eq!(err.stage, "tls_expect");
    assert!(ok_bus.opened_windows.is_empty());
}

#[test]
fn m6_toolbar_supports_url_go_submit_reload_back_and_safe_invalid_url() {
    let mut bus = MockTabBus::new();
    bus.pages.insert(
        String::from("/w1"),
        Value::Str(String::from(
            "<html><head><title>W1 Fixture</title></head><body><h1>RusticOS W1</h1></body></html>",
        )),
    );
    bus.pages.insert(
        String::from("/w2"),
        Value::Str(String::from(
            "<html><head><title>W2 Unicode</title></head><body><h1>Unicode W2</h1></body></html>",
        )),
    );
    bus.pages.insert(
        String::from("/w3"),
        Value::Str(String::from(
            "<html><head><title>W3 Page</title></head><body><h1>Page Three</h1></body></html>",
        )),
    );

    // 1. Edit URL bar and click [Go] -> navigate to /w2.
    bus.push_event(NODE_URL, "set_value", "https://fixture.rustic.test:8443/w2");
    bus.push_event(NODE_GO, "click", "");
    // 2. Invalid/non-HTTPS URL in address bar -> safely ignored without crashing tab.
    bus.push_event(NODE_URL, "set_value", "http://insecure.example/bad");
    bus.push_event(NODE_GO, "click", "");
    // 3. Reload [R] -> reloads /w2 cleanly.
    bus.push_event(NODE_RELOAD, "click", "");
    // 4. Submit URL bar directly -> navigates to /w3.
    bus.push_event(NODE_URL, "submit", "https://fixture.rustic.test:8443/w3");
    // 5. Click [<] Back twice -> /w2, then /w1.
    bus.push_event(NODE_BACK, "click", "");
    bus.push_event(NODE_BACK, "click", "");
    // 6. Close cleanly.
    bus.push_event(0, "close", "");

    let cfg = TabConfig::parse("url=https://fixture.rustic.test:8443/w1 mode=interactive").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.final_url, "https://fixture.rustic.test:8443/w1");
    assert_eq!(bus.closed_windows, vec![1]);
    assert_eq!(
        bus.get_paths,
        vec!["/w1", "/w2", "/w2", "/w3", "/w2", "/w1"]
    );

    // Verify toolbar nodes exist with fixed IDs and page heading is shifted by +TOOLBAR_HEIGHT.
    assert!(
        bus.last_scene_nodes
            .iter()
            .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BACK))
    );
    assert!(
        bus.last_scene_nodes
            .iter()
            .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_RELOAD))
    );
    let url_node = bus
        .last_scene_nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_URL))
        .expect("url bar node");
    assert_eq!(
        url_node.get("value").and_then(Value::as_str),
        Some("https://fixture.rustic.test:8443/w1")
    );
    assert!(
        bus.last_scene_nodes
            .iter()
            .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_GO))
    );
    let h1 = bus
        .find_node("heading", "RusticOS W1")
        .expect("W1 heading node");
    assert!(
        h1.get("y").and_then(Value::as_u64).unwrap_or(0) >= u64::from(TOOLBAR_HEIGHT),
        "page heading y must be offset below toolbar"
    );
}

#[test]
fn m6_live_resize_relayouts_page_and_preserves_cached_images() {
    let mut bus = MockTabBus::new();
    bus.pages.insert(
        String::from("/w1"),
        Value::Str(String::from(
            "<html><head><title>W1 Resize</title></head><body>\
             <h1>Resize Test</h1>\
             <img src=\"/img/logo.ppm\" width=\"2\" height=\"2\">\
             </body></html>",
        )),
    );
    bus.pages.insert(
        String::from("/img/logo.ppm"),
        Value::Str(String::from(
            "P3\n2 2\n255\n255 0 0  0 255 0\n0 0 255  255 255 0\n",
        )),
    );
    bus.push_event(0, "resize", "720x500");
    bus.push_event(0, "close", "");

    let cfg = TabConfig::parse("url=https://fixture.rustic.test:8443/w1 mode=interactive").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.images_loaded, 1);
    assert_eq!(report.events_handled, 2);
    // Resize must reuse cached images without refetching over the network.
    assert_eq!(bus.get_paths, vec!["/w1", "/img/logo.ppm"]);

    assert_eq!(
        bus.last_scene_nodes[0].get("w").and_then(Value::as_u64),
        Some(720)
    );
    assert_eq!(
        bus.last_scene_nodes[0].get("h").and_then(Value::as_u64),
        Some(500)
    );
    let url_node = bus
        .last_scene_nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_URL))
        .expect("url node");
    assert_eq!(url_node.get("w").and_then(Value::as_u64), Some(572));
    let go_node = bus
        .last_scene_nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_GO))
        .expect("go node");
    assert_eq!(go_node.get("x").and_then(Value::as_u64), Some(676));

    let img_cmd = bus
        .last_scene_cmds
        .iter()
        .find(|c| c.get("kind").and_then(Value::as_str) == Some("image"))
        .expect("cached DrawImage command preserved after resize");
    assert!(img_cmd.get("y").and_then(Value::as_u64).unwrap_or(0) >= u64::from(CHROME_HEIGHT));
}

#[test]
fn m17_multi_tab_bookmarks_svg_flexbox_and_js_fetch_work_end_to_end() {
    let mut bus = MockTabBus::new();
    let m17_html = r##"<html><head><title>M17 App</title><style>
        .row { display: flex; flex-direction: row; gap: 8px; }
        .card { width: 100px; height: 40px; }
    </style></head><body>
        <div class="row">
            <div class="card"><svg aria-label="Badge" width="16" height="16"><rect x="0" y="0" width="16" height="16" fill="#0080ff"/></svg></div>
            <div class="card"><p id="api_out">waiting</p></div>
        </div>
        <button id="load_api">Fetch API</button>
        <script>
            document.querySelector("#load_api").addEventListener("click", function() {
                fetch("/api/info").then(r => r.json()).then(d => {
                    let el = document.createElement("span");
                    el.id = "fetched";
                    el.textContent = d.os + ":" + d.items.filter(x => x > 1).join(",");
                    document.querySelector("#api_out").appendChild(el);
                });
            });
        </script>
    </body></html>"##;
    let tab2_html =
        "<html><head><title>Tab Two</title></head><body><h1>Second Tab</h1></body></html>";

    let probe = WebPage::load("https://fixture.rustic.test:8443/m17", m17_html, 500, 300);
    let btn_id = probe.dom().get_element_by_id("load_api").unwrap() as u64;

    bus.pages
        .insert(String::from("/m17"), Value::Str(String::from(m17_html)));
    bus.pages
        .insert(String::from("/tab2"), Value::Str(String::from(tab2_html)));
    bus.pages.insert(
        String::from("/api/info"),
        Value::Str(String::from(r#"{"os":"RusticOS","items":[1,2,3]}"#)),
    );

    // 1. Trigger JS fetch("/api/info") via button click.
    bus.push_event(btn_id, "click", "");
    // 2. Bookmark current URL, open new tab at /tab2, switch back to tab 1, then close tab 2.
    bus.push_event(NODE_BOOKMARK, "click", "");
    bus.push_event(
        NODE_NEW_TAB,
        "click",
        "https://fixture.rustic.test:8443/tab2",
    );
    bus.push_event(NODE_TAB_BASE, "click", "");
    bus.push_event(0, "close", "");

    let cfg =
        TabConfig::parse("url=https://fixture.rustic.test:8443/m17 mode=interactive").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.final_url, "https://fixture.rustic.test:8443/m17");
    assert!(bus.get_paths.iter().any(|p| p == "/api/info"));
    assert!(bus.get_paths.iter().any(|p| p == "/tab2"));

    // Verify fetched dynamic DOM content, inline SVG DrawImage, bookmark indicator, and 2 tabs.
    let fetched = bus
        .find_node("paragraph", "fetched")
        .expect("fetched span node");
    assert_eq!(
        fetched.get("text").and_then(Value::as_str),
        Some("RusticOS:2,3")
    );
    let bm = bus.find_node("button", "bookmark").expect("bookmark btn");
    assert_eq!(bm.get("text").and_then(Value::as_str), Some("*1"));
    assert!(bus.find_node("button", "tab_2").is_some());
    assert!(
        bus.last_scene_cmds
            .iter()
            .any(|c| c.get("kind").and_then(Value::as_str) == Some("image"))
    );
}

#[test]
fn m25_browser_downloads_save_to_user_home_and_keep_etc_denied() {
    assert_eq!(
        sanitize_download_filename("https://example.test/files/hello.txt?v=1", ""),
        "hello.txt"
    );
    assert_eq!(
        sanitize_download_filename("https://example.test/x", "../../etc/passwd"),
        "passwd"
    );
    assert!(is_downloadable_url("https://example.test/pkg/app.rpkg"));
    assert!(!is_downloadable_url("https://example.test/index.html"));

    let mut bus = MockTabBus::new();
    let page_html = "<html><head><title>Downloads</title></head><body>\
        <a id=\"dl_link\" href=\"/files/report.txt\" download=\"safe-report.txt\">Download Report</a>\
        </body></html>";
    let probe = WebPage::load("https://fixture.rustic.test:8443/dl", page_html, 500, 300);
    let dl_link_id = probe.dom().get_element_by_id("dl_link").unwrap() as u64;

    bus.pages
        .insert(String::from("/dl"), Value::Str(String::from(page_html)));
    bus.pages.insert(
        String::from("/files/report.txt"),
        Value::Str(String::from("RusticOS M25 Downloaded Report")),
    );
    bus.pages.insert(
        String::from("/pkg/demo.rpkg"),
        Value::Bytes(vec![0x52, 0x50, 0x4b, 0x47, 0x01, 0x02]),
    );

    // 1. Click <a download="safe-report.txt"> -> saves to /home/joe/Downloads/safe-report.txt
    bus.push_event(dl_link_id, "click", "");
    // 2. Navigate URL bar to .rpkg -> downloads binary payload via Value::Bytes
    bus.push_event(
        NODE_URL,
        "submit",
        "https://fixture.rustic.test:8443/pkg/demo.rpkg",
    );
    // 3. Click [DL] toolbar button -> saves current page
    bus.push_event(NODE_DOWNLOAD, "click", "");
    bus.push_event(0, "close", "");

    let cfg = TabConfig::parse(
        "url=https://fixture.rustic.test:8443/dl mode=interactive probe_vfs_denied=1",
    )
    .unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert!(report.vfs_denied_ok, "/etc/ssl/ca.der must remain denied");
    assert_eq!(report.downloads_saved, 3);
    assert!(report.format_line().contains("downloads=3"));
    assert_eq!(
        bus.written_files.get("/home/joe/Downloads/safe-report.txt"),
        Some(&b"RusticOS M25 Downloaded Report".to_vec())
    );
    assert_eq!(
        bus.written_files.get("/home/joe/Downloads/demo.rpkg"),
        Some(&vec![0x52, 0x50, 0x4b, 0x47, 0x01, 0x02])
    );
    assert!(bus.written_files.contains_key("/home/joe/Downloads/dl"));
    assert_eq!(bus.notifications.len(), 3);
    assert_eq!(bus.notifications[0].0, "Download Complete");
}

#[test]
fn m31_about_library_persistent_bookmarks_history_and_large_image_downscale() {
    // 1. Large 320x240 image smoothly downscales to fit within MAX_INLINE_IMAGE_BYTES.
    let big = rustic_web::DecodedImage {
        width: 320,
        height: 240,
        pixels_argb: vec![0xFF12_3456; 320 * 240],
    };
    let (dw, dh, argb) = fit_image_to_inline_budget(&big).expect("downscaled image");
    assert!(dw < 320 && dh < 240 && dw > 60 && dh > 40);
    assert!(argb.len() <= MAX_INLINE_IMAGE_BYTES);
    assert_eq!(argb.len(), (dw as usize) * (dh as usize) * 4);

    // 2. Interactive browser persists bookmarks & history in /home/joe/.browser/
    // and renders clickable links on `about:home` via [Lib].
    let mut bus = MockTabBus::new();
    bus.pages.insert(
        String::from("/news"),
        Value::Str(String::from(
            "<html><head><title>News</title></head><body><h1>Rustic News</h1></body></html>",
        )),
    );
    bus.push_event(NODE_BOOKMARK, "click", "");
    bus.push_event(NODE_LIBRARY, "click", "");
    bus.push_event(0, "close", "");

    let cfg =
        TabConfig::parse("url=https://fixture.rustic.test:8443/news mode=interactive").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.final_url, "about:home");
    assert_eq!(
        bus.written_files.get("/home/joe/.browser/bookmarks.txt"),
        Some(&b"https://fixture.rustic.test:8443/news\n".to_vec())
    );
    assert_eq!(
        bus.written_files.get("/home/joe/.browser/history.txt"),
        Some(&b"https://fixture.rustic.test:8443/news\n".to_vec())
    );
    let news_links = bus
        .last_scene_nodes
        .iter()
        .filter(|n| {
            n.get("role").and_then(Value::as_str) == Some("link")
                && n.get("name").and_then(Value::as_str)
                    == Some("https://fixture.rustic.test:8443/news")
        })
        .count();
    assert_eq!(news_links, 2); // 1 in Bookmarks, 1 in Recent History!
    assert!(bus.find_node("button", "library").is_some());
}

#[test]
fn m37_downloads_manager_scrollbar_and_scroll_clipping() {
    let mut bus = MockTabBus::new();
    let mut tall_body = String::from(
        "<html><head><title>Tall Page</title></head><body>\
         <button id=\"top_btn\">Top Button</button>",
    );
    for i in 0..30 {
        tall_body.push_str(&format!("<p>Paragraph line number {i} for scroll test</p>"));
    }
    tall_body.push_str("</body></html>");
    bus.pages
        .insert(String::from("/tall"), Value::Str(tall_body));

    // 1. Scroll down via negative wheel delta, verify scrollbar thumb moves and top node clips out.
    bus.push_event(0, "scroll", "-4");
    // 2. Click [DL] on HTTPS page -> saves file & writes persistent downloads.txt log.
    bus.push_event(NODE_DOWNLOAD, "click", "");
    // 3. Click [Lib] -> about:home, then click [DL] on about:home -> opens about:downloads!
    bus.push_event(NODE_LIBRARY, "click", "");
    bus.push_event(NODE_DOWNLOAD, "click", "");
    bus.push_event(0, "close", "");

    let cfg =
        TabConfig::parse("url=https://fixture.rustic.test:8443/tall mode=interactive").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.downloads_saved, 1);
    assert_eq!(report.final_url, "about:downloads");

    // Verify persistent downloads log was written to /home/joe/.browser/downloads.txt.
    let dl_log = bus
        .written_files
        .get("/home/joe/.browser/downloads.txt")
        .expect("downloads.txt persisted");
    let dl_log_str = core::str::from_utf8(dl_log).unwrap();
    assert!(dl_log_str.contains("tall|"), "dl_log={dl_log_str}");
    assert!(dl_log_str.contains("|Saved|/home/joe/Downloads/tall|"));

    // Verify `about:downloads` rendered the downloaded filename & status in the table.
    let drawn_texts: Vec<&str> = bus
        .last_scene_cmds
        .iter()
        .filter_map(|c| c.get("text").and_then(Value::as_str))
        .collect();
    let joined = drawn_texts.join(" ");
    let compact = drawn_texts.join("");
    assert!(joined.contains("Download Manager (1)"), "joined={joined}");
    assert!(joined.contains("Saved"), "joined={joined}");
    assert!(
        compact.contains("/home/joe/Downloads/tall"),
        "compact={compact}"
    );

    // Verify visual scrollbar track/thumb & top-clipping directly on encode_browser_scene.
    let tall_html = bus.pages.get("/tall").unwrap().as_str().unwrap();
    let page = WebPage::load("https://fixture.rustic.test:8443/tall", tall_html, 500, 200);
    let (_, cmds_top) = encode_browser_scene(
        &page,
        &[String::from("Tall")],
        0,
        0,
        "https://fixture.rustic.test:8443/tall",
        false,
        500,
        256,
        0,
    );
    let (nodes_scrolled, cmds_scrolled) = encode_browser_scene(
        &page,
        &[String::from("Tall")],
        0,
        0,
        "https://fixture.rustic.test:8443/tall",
        false,
        500,
        256,
        160,
    );
    let thumb_y = |cmds: &[Value]| -> u64 {
        cmds.iter()
            .find(|c| {
                c.get("kind").and_then(Value::as_str) == Some("fill_rect")
                    && c.get("color").and_then(Value::as_u64) == Some(0xFF64_748B)
            })
            .and_then(|c| c.get("y").and_then(Value::as_u64))
            .expect("scrollbar thumb")
    };
    assert!(
        thumb_y(&cmds_scrolled) > thumb_y(&cmds_top),
        "scrollbar thumb must move down when scrolled"
    );
    // Every page semantic node (id < NODE_BACK) must sit at y >= CHROME_HEIGHT after scrolling.
    for n in &nodes_scrolled {
        let id = n.get("id").and_then(Value::as_u64).unwrap_or(0);
        if id > 0 && id < NODE_BACK {
            let y = n.get("y").and_then(Value::as_u64).unwrap_or(0);
            assert!(
                y >= u64::from(CHROME_HEIGHT),
                "scrolled page node {id} leaked into chrome at y={y}"
            );
        }
    }

    // Regression: focusing a page <input> or URL bar must yield exclusive semantic focus
    // (active tab pill must NOT steal `focused=true` ahead of inputs).
    let mut form_page = WebPage::load(
        "https://fixture.rustic.test:8443/f",
        "<html><body><input id=\"u\" name=\"u\" value=\"\"></body></html>",
        500,
        200,
    );
    let inp_id = form_page.dom().get_element_by_id("u").unwrap();
    assert!(form_page.focus_node(inp_id));
    let (focused_nodes, _) = encode_browser_scene(
        &form_page,
        &[String::from("Form")],
        0,
        0,
        "https://fixture.rustic.test:8443/f",
        false,
        500,
        256,
        0,
    );
    let focused_ids: Vec<u64> = focused_nodes
        .iter()
        .filter(|n| n.get("focused").and_then(Value::as_bool) == Some(true))
        .filter_map(|n| n.get("id").and_then(Value::as_u64))
        .collect();
    assert_eq!(focused_ids, vec![inp_id as u64]);
}

#[test]
fn m39_external_css_forward_history_ctrl_t_l_and_in_page_find() {
    let mut bus = MockTabBus::new();
    bus.pages.insert(
        String::from("/p1"),
        Value::Str(String::from(
            "<html><head><title>Page One</title>\
             <link rel=\"stylesheet\" href=\"/style.css\"></head><body>\
             <h1>Web v6 Heading</h1>\
             <div class=\"card\"><p>First needle rustic</p><p>Second needle rustic</p></div>\
             </body></html>",
        )),
    );
    bus.pages.insert(
        String::from("/style.css"),
        Value::Str(String::from(
            ".card { background-color: #dbeafe; } h1 { color: #b91c1c; }",
        )),
    );
    bus.pages.insert(
        String::from("/p2"),
        Value::Str(String::from(
            "<html><head><title>Page Two</title></head><body><h1>Second</h1></body></html>",
        )),
    );

    // 1. Navigate /p1 -> /p2, Back [<] -> /p1, Forward [>] -> /p2, Back [<] -> /p1.
    bus.push_event(NODE_URL, "submit", "https://fixture.rustic.test:8443/p2");
    bus.push_event(NODE_BACK, "click", "");
    bus.push_event(NODE_FORWARD, "click", "");
    bus.push_event(NODE_BACK, "click", "");
    // 2. Ctrl+F opens Find Bar, search "rustic" -> 2 matches highlighted, click Next -> 2/2.
    bus.push_event(0, "shortcut", "ctrl+f");
    bus.push_event(NODE_FIND_INPUT, "set_value", "rustic");
    bus.push_event(NODE_FIND_NEXT, "click", "");
    // 3. Ctrl+T opens a new tab at about:home with URL bar focused, then Ctrl+W closes it back to /p1.
    bus.push_event(0, "shortcut", "ctrl+t");
    bus.push_event(0, "shortcut", "ctrl+w");
    bus.push_event(0, "close", "");

    let cfg = TabConfig::parse("url=https://fixture.rustic.test:8443/p1 mode=interactive").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.final_url, "https://fixture.rustic.test:8443/p1");
    assert!(bus.get_paths.iter().any(|p| p == "/style.css"));

    // Verify external CSS applied (.card bg #dbeafe), 2x scaled h1 text_scaled emitted,
    // Find bar shows "2/2" and orange active highlight rect (0xFFFB_923C)!
    let has_card_bg = bus.last_scene_cmds.iter().any(|c| {
        c.get("kind").and_then(Value::as_str) == Some("fill_rect")
            && c.get("color").and_then(Value::as_u64) == Some(0xFFDB_EAFE)
    });
    assert!(has_card_bg, "external CSS .card background missing");
    let has_scaled_h1 = bus.last_scene_cmds.iter().any(|c| {
        c.get("kind").and_then(Value::as_str) == Some("text_scaled")
            && c.get("scale").and_then(Value::as_u64) == Some(2)
            && c.get("color").and_then(Value::as_u64) == Some(0xFFB9_1C1C)
    });
    assert!(has_scaled_h1, "2x scaled h1 text_scaled command missing");
    let has_active_find_hl = bus.last_scene_cmds.iter().any(|c| {
        c.get("kind").and_then(Value::as_str) == Some("fill_rect")
            && c.get("color").and_then(Value::as_u64) == Some(0xFFFB_923C)
    });
    assert!(has_active_find_hl, "active find match highlight missing");
    let has_count_2_of_2 = bus.last_scene_cmds.iter().any(|c| {
        c.get("kind").and_then(Value::as_str) == Some("text")
            && c.get("text").and_then(Value::as_str) == Some("2/2")
    });
    assert!(has_count_2_of_2, "find bar match counter '2/2' missing");
}

#[test]
fn m43_browser_v7_navigates_bracketed_ipv6_url_and_relative_links() {
    let mut bus = MockTabBus::new();
    bus.pages.insert(
        String::from("/v6"),
        Value::Str(String::from(
            "<html><head><title>IPv6 Home</title></head>\
             <body><h1>IPv6 Native</h1><a id=\"next\" href=\"/v6/sub\">Next</a></body></html>",
        )),
    );
    bus.pages.insert(
        String::from("/v6/sub"),
        Value::Str(String::from(
            "<html><head><title>IPv6 Sub</title></head><body><h1>Sub OK</h1></body></html>",
        )),
    );
    bus.push_event(NODE_URL, "submit", "https://[fec0::2]:8443/v6/sub");
    bus.push_event(0, "close", "");

    let cfg = TabConfig::parse("url=https://[fec0::2]:8443/v6 mode=interactive").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.final_url, "https://[fec0::2]:8443/v6/sub");
    assert!(bus.get_paths.iter().any(|p| p == "/v6"));
    assert!(bus.get_paths.iter().any(|p| p == "/v6/sub"));
}

#[test]
fn m59_quickjs_two_phase_fetch_origin_storage_click_and_truetype_typography() {
    let mut bus = MockTabBus::new();
    let html = concat!(
        "<html><head><title>M59 App</title></head><body>",
        "<h1 style=\"font-size:32px\">Hero Title</h1>",
        "<p id=\"out\">loading</p>",
        "<button id=\"btn\">Run</button>",
        "<pre>const x = 42;</pre>",
        "<script>async function init(){ await fetch('/api/msg'); }</script>",
        "</body></html>"
    );
    bus.pages
        .insert(String::from("/app"), Value::Str(String::from(html)));
    bus.pages.insert(
        String::from("/api/msg"),
        Value::Str(String::from("{\"msg\":\"from-h2\"}")),
    );
    // Find DOM node IDs of `#out` and `#btn` deterministically by loading a mirror DOM.
    let mirror = WebPage::load_deferred_scripts("https://a.test:8443/app", html, 500, 300);
    let out_id = mirror.dom().get_element_by_id("out").unwrap();
    let btn_id = mirror.dom().get_element_by_id("btn").unwrap();

    // Pass 1 asks browser-tab to prefetch `/api/msg`.
    bus.js_responses.push_back(String::from(
        "{\"ok\":true,\"engine\":\"quickjs-2026-06-04\",\"dom_ops\":[],\"storage\":{},\"need_fetch\":[\"/api/msg\"],\"listeners\":[],\"console\":[],\"error\":null}",
    ));
    // Pass 2 mutates `#out`, persists origin localStorage, and registers `#btn` click listener.
    bus.js_responses.push_back(format!(
        "{{\"ok\":true,\"engine\":\"quickjs-2026-06-04\",\"dom_ops\":[{{\"op\":\"set_text\",\"id\":{out_id},\"text\":\"h2-ok\"}}],\"storage\":{{\"tok\":\"alpha\"}},\"need_fetch\":[],\"listeners\":[{btn_id}],\"console\":[],\"error\":null}}"
    ));
    // Click pass on `#btn` updates `#out` to `clicked-alpha`.
    bus.js_responses.push_back(format!(
        "{{\"ok\":true,\"engine\":\"quickjs-2026-06-04\",\"dom_ops\":[{{\"op\":\"set_text\",\"id\":{out_id},\"text\":\"clicked-alpha\"}}],\"storage\":{{\"tok\":\"alpha\",\"clicks\":\"1\"}},\"need_fetch\":[],\"listeners\":[{btn_id}],\"console\":[],\"error\":null}}"
    ));

    let cfg = TabConfig::parse(
        "url=https://a.test:8443/app mode=once probe_vfs_denied=1 user_click_id=btn",
    )
    .unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert!(report.vfs_denied_ok);
    assert!(report.user_click_ok);
    assert_eq!(report.js_engine, "quickjs-2026-06-04");
    assert!(report.format_line().contains("js=quickjs-2026-06-04"));
    assert!(bus.get_paths.iter().any(|p| p == "/api/msg"));
    assert_eq!(bus.js_submitted.len(), 3);
    assert!(bus.js_submitted[1].contains("from-h2"));
    assert!(bus.js_submitted[2].contains("\"tok\":\"alpha\""));
    assert!(bus.js_submitted[2].contains("\"elem_id\":\"btn\""));

    // Verify rendered scene carries 3x TrueType scaled hero heading, TrueType mono `<pre>`,
    // and QuickJS click-updated DOM text `clicked-alpha`.
    assert!(bus.last_scene_cmds.iter().any(|c| {
        c.get("kind").and_then(Value::as_str) == Some("text_scaled")
            && c.get("scale").and_then(Value::as_u64) == Some(3)
    }));
    assert!(bus.last_scene_cmds.iter().any(|c| {
        c.get("kind").and_then(Value::as_str) == Some("text_mono")
            && c.get("text").and_then(Value::as_str) == Some("const x = 42;")
    }));
    assert!(bus.last_scene_cmds.iter().any(|c| {
        c.get("kind").and_then(Value::as_str) == Some("text")
            && c.get("text").and_then(Value::as_str) == Some("clicked-alpha")
    }));
}

#[test]
fn m85_browser_v9_canvas2d_external_script_and_live_timer_repaint() {
    let mut bus = MockTabBus::new();
    let html = concat!(
        "<!DOCTYPE html><html><head><title>V9 Live</title></head><body>",
        "<p id=\"tick\">boot</p>",
        "<canvas id=\"cv\" width=\"60\" height=\"40\"></canvas>",
        "<script src=\"/app.js\"></script>",
        "</body></html>"
    );
    let ext_js = concat!(
        "const ctx = document.getElementById(\"cv\").getContext(\"2d\");",
        "ctx.fillStyle = \"#ff0000\";",
        "ctx.fillRect(0, 0, 20, 20);",
        "requestAnimationFrame(function() {",
        "  document.getElementById(\"tick\").textContent = \"raf-ticked\";",
        "  const c2 = document.getElementById(\"cv\").getContext(\"2d\");",
        "  c2.fillStyle = \"#00ff00\";",
        "  c2.fillRect(20, 0, 20, 20);",
        "});"
    );
    bus.pages
        .insert(String::from("/v9"), Value::Str(String::from(html)));
    bus.pages
        .insert(String::from("/app.js"), Value::Str(String::from(ext_js)));

    // Run interactively with timeout_ticks=30: poll sleeps advance clock by +10 ticks (+100ms),
    // firing the rAF callback, mutating DOM + Canvas2D, and repainting the scene!
    let cfg = TabConfig::parse(
        "url=https://fixture.rustic.test:8443/v9 mode=interactive timeout_ticks=30",
    )
    .unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert!(bus.get_paths.iter().any(|p| p == "/app.js"));
    assert!(bus.scene_pushes >= 2, "expected live timer repaint");
    assert_eq!(report.final_url, "https://fixture.rustic.test:8443/v9");

    // Verify timer-updated DOM text appears in the repainted scene.
    assert!(bus.last_scene_cmds.iter().any(|c| {
        c.get("kind").and_then(Value::as_str) == Some("text")
            && c.get("text").and_then(Value::as_str) == Some("raf-ticked")
    }));

    // Verify Canvas2D emitted a bounded `image` cmd carrying both red (initial) and green (rAF) pixels.
    let img_cmd = bus
        .last_scene_cmds
        .iter()
        .find(|c| c.get("kind").and_then(Value::as_str) == Some("image"))
        .expect("missing canvas2d image draw command");
    let Some(Value::Bytes(argb)) = img_cmd.get("argb") else {
        panic!("canvas image missing argb bytes");
    };
    assert_eq!(argb.len(), 60 * 40 * 4);
    assert!(argb.len() <= 65_536);
    // Pixel (0, 0) = 0xFFFF0000 (red), pixel (20, 0) = 0xFF00FF00 (green).
    let px0 = u32::from_le_bytes(argb[0..4].try_into().unwrap());
    let px20 = u32::from_le_bytes(argb[20 * 4..20 * 4 + 4].try_into().unwrap());
    assert_eq!(px0, 0xFFFF_0000);
    assert_eq!(px20, 0xFF00_FF00);
}

#[test]
fn m85_browser_v9_local_file_url_loads_relative_external_script_over_vfs() {
    let mut bus = MockTabBus::new();
    bus.vfs_files.insert(
        String::from("/home/joe/demo/index.html"),
        b"<!DOCTYPE html><html><head><title>Local V9</title></head><body><p id=\"msg\">before</p><script src=\"main.js\"></script></body></html>".to_vec(),
    );
    bus.vfs_files.insert(
        String::from("/home/joe/demo/main.js"),
        b"document.getElementById(\"msg\").textContent = \"vfs-script-ok\";".to_vec(),
    );
    let cfg = TabConfig::parse("url=file:///home/joe/demo/index.html mode=once").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.final_url, "file:///home/joe/demo/index.html");
    assert!(bus.last_scene_cmds.iter().any(|c| {
        c.get("kind").and_then(Value::as_str) == Some("text")
            && c.get("text").and_then(Value::as_str) == Some("vfs-script-ok")
    }));
}

#[test]
fn m93_browser_chrome_adapts_to_dark_light_accent_and_emits_v5_vectors() {
    use rustic_sdk::ui_kit::ThemePalette;

    let html = "<html><head><title>Adaptive</title></head><body><h1>Hello</h1></body></html>";
    let mut dark_bus = MockTabBus::new();
    dark_bus
        .pages
        .insert(String::from("/t"), Value::Str(String::from(html)));
    let cfg = TabConfig::parse("url=https://fixture.rustic.test:8443/t mode=once").unwrap();
    execute(&cfg, &mut dark_bus).unwrap();

    let dark_pal = ThemePalette::dark();
    assert!(dark_bus.last_scene_cmds.iter().any(|c| {
        c.get("kind").and_then(Value::as_str) == Some("fill_rect")
            && c.get("color").and_then(Value::as_u64) == Some(u64::from(dark_pal.bg_surface))
    }));
    assert!(
        dark_bus
            .last_scene_cmds
            .iter()
            .any(|c| c.get("kind").and_then(Value::as_str) == Some("icon"))
    );
    assert!(
        dark_bus.last_scene_cmds.len() < 160,
        "expected < 160 cmds, got {}",
        dark_bus.last_scene_cmds.len()
    );

    let mut light_bus = MockTabBus::new();
    light_bus
        .pages
        .insert(String::from("/t"), Value::Str(String::from(html)));
    light_bus.shell_config = Some(Value::Map(vec![
        (String::from("theme"), Value::Str(String::from("light"))),
        (String::from("accent"), Value::Str(String::from("azure"))),
    ]));
    execute(&cfg, &mut light_bus).unwrap();
    let light_pal = ThemePalette::for_theme(false, rustic_sdk::ui_kit::AccentKind::Azure);
    assert!(light_bus.last_scene_cmds.iter().any(|c| {
        c.get("kind").and_then(Value::as_str) == Some("fill_rect")
            && c.get("color").and_then(Value::as_u64) == Some(u64::from(light_pal.bg_sidebar))
    }));
    assert!(light_bus.last_scene_cmds.iter().any(|c| {
        c.get("kind").and_then(Value::as_str) == Some("rounded_rect")
            && c.get("color").and_then(Value::as_u64) == Some(u64::from(light_pal.accent))
    }));
}

#[test]
fn https_get_too_large_streams_multi_chunk_html_over_256_kib_and_renders() {
    let mut bus = MockTabBus::new();
    bus.too_large_paths.push(String::from("/large"));
    let pad_a = "a".repeat(100_000);
    let pad_b = "b".repeat(100_000);
    let pad_c = "c".repeat(80_000);
    let c1 = format!(
        "<html><head><title>Large Streamed Page</title></head><body><h1>Streamed Hero</h1><!-- {pad_a}"
    );
    let c3 = format!("{pad_c} --><p id=\"tail\">Stream Tail Verified</p></body></html>");
    let total_len = c1.len() + pad_b.len() + c3.len();
    assert!(total_len > 256 * 1024);
    bus.stream_chunks
        .push_back((0, false, String::new(), false));
    bus.stream_chunks.push_back((200, true, c1, false));
    bus.stream_chunks.push_back((200, true, pad_b, false));
    bus.stream_chunks.push_back((200, true, c3, true));

    let cfg = TabConfig::parse("url=https://fixture.rustic.test:8443/large ip=10.0.2.2 mode=once")
        .unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.window_id, 1);
    assert_eq!(
        bus.opened_windows,
        vec!["Large Streamed Page — RusticBrowser"]
    );
    assert_eq!(
        bus.stream_starts,
        vec![(
            String::from("GET"),
            String::from("fixture.rustic.test"),
            8443,
            String::from("/large"),
            Some(String::from("10.0.2.2")),
        )]
    );
    assert!(bus.find_node("heading", "Streamed Hero").is_some());
    assert_eq!(
        bus.find_node("paragraph", "tail")
            .and_then(|n| n.get("text"))
            .and_then(Value::as_str),
        Some("Stream Tail Verified")
    );
}
