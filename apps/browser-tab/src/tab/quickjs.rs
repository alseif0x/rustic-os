// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 QuickJS (`js.*` RBus) bridge and origin-scoped `localStorage`
//! for `browser-tab`.
//!
//! When `/apps/qjs.elf` is installed, inline page scripts and registered click handlers
//! execute inside a dedicated single-job Ring-3 QuickJS ES2023+ worker holding ONLY
//! `service:js` (`READ | WRITE`) — ZERO VFS, network, UI, or device authority.
//! Any `fetch(url)` calls are resolved in a second pass strictly by `browser-tab`
//! using its own `service:net` capability (TLS 1.3 + HTTP/2 + IPv6 + per-tab firewall).
//! When `/apps/qjs.elf` is absent, execution falls back seamlessly to `rustic-web`'s
//! built-in interpreter.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, RBusError, Value};
use rustic_web::dom_bridge::{
    DomBridgeResult, origin_key, parse_dom_bridge_result, serialize_dom_job,
};
use rustic_web::{HttpMethod, WebPage, resolve_url};

use super::TabBus;
use super::network::{TabFetchBridge, fetch_https_raw, fetch_url_bytes};

const MAX_ORIGINS: usize = 16;
const MAX_ORIGIN_KEYS: usize = 64;
const MAX_POLL_WAIT_TICKS: u64 = 1500;
const MAX_FETCH_URLS_PER_PASS: usize = 8;
const MAX_PREFETCH_BODY_BYTES: usize = 16_384;
const MAX_EXTERNAL_SCRIPTS: usize = 8;
const MAX_EXTERNAL_SCRIPT_BYTES: usize = 32_768;

/// Origin-scoped in-memory `localStorage` (`scheme://host:port` -> key/value map).
#[derive(Clone, Debug, Default)]
pub(super) struct OriginStorageStore {
    origins: BTreeMap<String, BTreeMap<String, String>>,
}

impl OriginStorageStore {
    pub(super) fn get_origin(&self, base_url: &str) -> BTreeMap<String, String> {
        let key = origin_key(base_url);
        self.origins.get(&key).cloned().unwrap_or_default()
    }

    pub(super) fn set_origin(&mut self, base_url: &str, entries: BTreeMap<String, String>) {
        let key = origin_key(base_url);
        if key.is_empty() {
            return;
        }
        if !self.origins.contains_key(&key)
            && self.origins.len() >= MAX_ORIGINS
            && let Some(first_key) = self.origins.keys().next().cloned()
        {
            self.origins.remove(&first_key);
        }
        let mut bounded = BTreeMap::new();
        for (k, v) in entries.into_iter().take(MAX_ORIGIN_KEYS) {
            bounded.insert(k, v);
        }
        self.origins.insert(key, bounded);
    }
}

enum BridgeOutcome {
    Applied,
    Unavailable,
}

fn submit_and_poll_job(
    payload: String,
    bus: &mut impl TabBus,
) -> Result<Option<DomBridgeResult>, ()> {
    let submit_req = CallRequest {
        service: String::from("js"),
        action: String::from("submit_job"),
        resource: String::from("service:js"),
        args: vec![(String::from("payload"), Value::Str(payload))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = match bus.call(&submit_req) {
        Ok(r) => r,
        Err(RBusError::Unsupported | RBusError::Denied | RBusError::NotFound) => {
            return Ok(None);
        }
        Err(_) => return Err(()),
    };
    if let Err(err) = resp.status {
        return match err {
            RBusError::Unsupported | RBusError::Denied | RBusError::NotFound => Ok(None),
            _ => Err(()),
        };
    }
    let Some(job_id) = resp
        .payload
        .get("job_id")
        .and_then(Value::as_u64)
        .filter(|&id| id > 0)
    else {
        return Err(());
    };

    let deadline = bus.clock_ticks().saturating_add(MAX_POLL_WAIT_TICKS);
    loop {
        let poll_req = CallRequest {
            service: String::from("js"),
            action: String::from("poll_result"),
            resource: String::from("service:js"),
            args: vec![(String::from("job_id"), Value::U64(job_id))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let poll_resp = bus.call(&poll_req).map_err(|_| ())?;
        if poll_resp.status.is_err() {
            return Err(());
        }
        if poll_resp.payload.get("ready").and_then(Value::as_bool) == Some(true) {
            let raw = poll_resp
                .payload
                .get("result")
                .and_then(Value::as_str)
                .unwrap_or("");
            return parse_dom_bridge_result(raw).map(Some).map_err(|_| ());
        }
        if bus.clock_ticks() >= deadline {
            return Err(());
        }
        bus.sleep_briefly();
    }
}

fn execute_quickjs_bridge(
    page: &mut WebPage,
    scripts: &[String],
    ip: Option<&str>,
    storage: &mut OriginStorageStore,
    click_event: Option<(usize, Option<&str>)>,
    bus: &mut impl TabBus,
) -> BridgeOutcome {
    let origin = origin_key(page.base_url());
    let current_storage = storage.get_origin(page.base_url());
    let click_arg = click_event.map(|(nid, eid)| (nid, eid.unwrap_or("")));
    let mut prefetched: BTreeMap<String, (u16, String)> = BTreeMap::new();

    for pass in 0..2 {
        let payload = serialize_dom_job(
            page.dom(),
            &origin,
            scripts,
            &current_storage,
            &prefetched,
            click_arg,
        );
        let result = match submit_and_poll_job(payload, bus) {
            Ok(Some(res)) => res,
            Ok(None) => return BridgeOutcome::Unavailable,
            Err(()) => return BridgeOutcome::Unavailable,
        };

        if pass == 0 && !result.need_fetch.is_empty() {
            for raw_url in result.need_fetch.iter().take(MAX_FETCH_URLS_PER_PASS) {
                let resolved = resolve_url(page.base_url(), raw_url.trim());
                let entry = match fetch_https_raw(&resolved, ip, HttpMethod::Get, None, bus) {
                    Ok((status, mut bytes)) => {
                        bytes.truncate(MAX_PREFETCH_BODY_BYTES);
                        let text = String::from_utf8(bytes)
                            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
                        (u16::try_from(status).unwrap_or(200), text)
                    }
                    Err((_, reason)) => (0u16, reason),
                };
                prefetched.insert(raw_url.clone(), entry);
            }
            continue;
        }

        if result.ok || !result.storage.is_empty() {
            storage.set_origin(page.base_url(), result.storage.clone());
        }
        page.apply_bridge_result(&result);
        return BridgeOutcome::Applied;
    }
    BridgeOutcome::Unavailable
}

/// Collects external `<script src="...">` (fetched over HTTPS or VFS `file://`)
/// and inline `<script>` sources in document order.
fn collect_ordered_scripts(
    page: &WebPage,
    ip: Option<&str>,
    bus: &mut impl TabBus,
) -> (Vec<String>, Vec<String>) {
    let ext_urls = page.external_script_srcs();
    let mut ext_iter = ext_urls.into_iter();
    let mut ext_fetched = 0usize;
    let mut ordered = Vec::new();
    let mut external_bodies = Vec::new();

    for sid in page.dom().find_by_tag("script") {
        let has_src = page
            .dom()
            .attr(sid, "src")
            .is_some_and(|s| !s.trim().is_empty());
        if has_src {
            if let Some(resolved) = ext_iter.next()
                && ext_fetched < MAX_EXTERNAL_SCRIPTS
            {
                ext_fetched += 1;
                if let Ok((status, mut bytes)) =
                    fetch_url_bytes(&resolved, ip, HttpMethod::Get, None, bus)
                    && (200..300).contains(&status)
                {
                    bytes.truncate(MAX_EXTERNAL_SCRIPT_BYTES);
                    if let Ok(text) = String::from_utf8(bytes)
                        && !text.trim().is_empty()
                    {
                        ordered.push(text.clone());
                        external_bodies.push(text);
                    }
                }
            }
        } else {
            let inline = page.dom().text_content(sid);
            if !inline.trim().is_empty() {
                ordered.push(inline);
            }
        }
    }
    (ordered, external_bodies)
}

/// Runs external `<script src="...">` and inline page scripts in document order using
/// the isolated Ring-3 QuickJS worker when installed, falling back seamlessly to
/// `rustic-web`'s built-in JS engine (supporting Canvas2D & timers) otherwise.
pub(super) fn run_page_scripts(
    page: &mut WebPage,
    ip: Option<&str>,
    storage: &mut OriginStorageStore,
    bus: &mut impl TabBus,
) -> Vec<String> {
    let (ordered_scripts, external_bodies) = collect_ordered_scripts(page, ip, bus);
    if ordered_scripts.is_empty() {
        return Vec::new();
    }
    match execute_quickjs_bridge(page, &ordered_scripts, ip, storage, None, bus) {
        BridgeOutcome::Applied => {}
        BridgeOutcome::Unavailable => {
            let mut bridge = TabFetchBridge {
                base_url: String::from(page.base_url()),
                ip: ip.map(String::from),
                bus,
            };
            for src in &ordered_scripts {
                page.exec_script_source(src, Some(&mut bridge));
            }
        }
    }
    external_bodies
}

/// Dispatches a DOM click event through QuickJS if `node_id` has an attached QuickJS
/// click listener, returning `true` if handled by QuickJS.
pub(super) fn dispatch_quickjs_click(
    page: &mut WebPage,
    node_id: usize,
    ip: Option<&str>,
    storage: &mut OriginStorageStore,
    bus: &mut impl TabBus,
) -> bool {
    if !page.has_external_click_listener(node_id) {
        return false;
    }
    let elem_id = page.dom().attr(node_id, "id").map(String::from);
    let scripts = page.inline_scripts();
    matches!(
        execute_quickjs_bridge(
            page,
            &scripts,
            ip,
            storage,
            Some((node_id, elem_id.as_deref())),
            bus
        ),
        BridgeOutcome::Applied
    )
}
